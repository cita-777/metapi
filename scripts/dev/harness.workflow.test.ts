import { describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { data, Evaluator, Lexer, Parser } from '@actions/expressions';
import { truthy } from '@actions/expressions/result';
import { load } from 'js-yaml';
import { minimatch, Minimatch } from 'minimatch';
import { parseOptions } from '../../test/scripts/e2e/run-proxy-e2e.mjs';

type Step = {
  id?: string;
  if?: string;
  uses?: string;
  run?: string;
  shell?: string;
  env?: Record<string, string>;
  with?: Record<string, string>;
};
type Job = {
  name: string;
  if?: string;
  needs?: string | string[];
  steps: Step[];
  outputs?: Record<string, string>;
  permissions?: Record<string, string>;
};
const ciWorkflow = readFileSync(resolve(process.cwd(), '.github/workflows/ci.yml'), 'utf8');
const { on, jobs } = load(ciWorkflow) as {
  on: { push: { 'paths-ignore': string[] } };
  jobs: Record<string, Job>;
};

const expressionBody = (value: string) => value.match(/^\s*\$\{\{(.*)\}\}\s*$/s)?.[1];

function evaluate(expression: string, context: Record<string, unknown>) {
  const { tokens } = new Lexer(expression).lex();
  const ast = new Parser(tokens, Object.keys(context), []).parse();
  return new Evaluator(ast, JSON.parse(JSON.stringify(context), data.reviver)).evaluate();
}

function evaluateIf(expression: string, context: Record<string, unknown>) {
  return truthy(evaluate(expressionBody(expression) ?? expression, context));
}

function checkLane(expression: string, lane: string) {
  for (const value of [undefined, '', 'true', 'false']) {
    const needs = { changes: { outputs: { [lane]: value } } };
    expect(evaluateIf(expression, { needs })).toBe(value !== 'false');
  }
}

describe('CI change lanes', () => {
  const lanes = ['web', 'desktop', 'db', 'e2e', 'docs'];
  const filter = jobs.changes.steps.find((step) => step.id === 'filter')!;
  const rules = load(filter.with!.filters) as Record<string, unknown[]>;
  // 展开 filters 内的 YAML 锚点。当前规则只使用正向的 * 和 **。
  const patterns = (lane: string) => rules[lane].flat(Infinity) as string[];
  const matches = (lane: string, path: string) =>
    patterns(lane).some((glob) => minimatch(path, glob, { dot: true }));

  it('runs all lanes outside PRs, above the PR files limit, or without filter outputs', () => {
    expect(on.push).toEqual({
      branches: ['main', 'master'],
      'paths-ignore': [
        'docs/**', 'README.md', 'README_CN.md', 'CONTRIBUTING.md', 'SECURITY.md', 'CODE_OF_CONDUCT.md',
      ],
    });
    expect(on).toHaveProperty('pull_request');
    expect(on).toHaveProperty('workflow_dispatch');
    expect(jobs.changes.if).toBeUndefined();
    expect(jobs.changes.permissions?.['pull-requests']).toBe('read');
    expect(filter.uses).toMatch(/^dorny\/paths-filter@[0-9a-f]{40}$/);
    for (const [event_name, changed_files, expected] of [
      ['pull_request', 3000, true], ['pull_request', 3001, false],
      ['push', 1, false], ['workflow_dispatch', 1, false],
    ] as const) {
      const github = { event_name, event: { pull_request: { changed_files } } };
      expect(evaluateIf(filter.if!, { github })).toBe(expected);
    }
    for (const lane of lanes) {
      const output = expressionBody(jobs.changes.outputs![lane]);
      if (!output) throw new Error(`Missing expression for ${lane}`);
      for (const value of [undefined, '', 'true', 'false']) {
        const steps = { filter: { outputs: { [lane]: value } } };
        expect(evaluate(output, { steps }).coerceString(), lane).toBe(value || 'true');
      }
    }
  });

  it.each([
    ['schema-mysql', 'db'], ['schema-postgres', 'db'],
    ['build-desktop', 'desktop'],
  ])('skips %s only with an explicit false from %s', (id, lane) => {
    expect(jobs[id].needs).toBe('changes');
    checkLane(jobs[id].if!, lane);
  });

  describe('docs and Storybook routing', () => {
    const repository = 'owner/metapi';
    const preview = jobs.storybook.steps.filter((step) =>
      step.run?.includes('npm run docs:build') || step.uses?.startsWith('actions/upload-artifact@'));
    const contextFor = (eventName: string, headRepository: string | undefined, outputs: Record<string, string>) => ({
      github: {
        event_name: eventName,
        repository,
        event: headRepository ? { pull_request: { head: { repo: { full_name: headRepository } } } } : {},
      },
      needs: { changes: { outputs } },
    });
    // 非 PR 不运行过滤步骤，所有通道取默认值 true。
    const lanesFor = (files: readonly string[] | null) => Object.fromEntries(lanes.map((lane) => [lane, String(
      files === null || files.some((path) => matches(lane, path)),
    )]));

    it.each([
      // 场景、事件、PR head 仓库、改动文件、storybook 是否运行、是否由 storybook 构建文档并上传预览、docs-build 是否运行
      ['same-repo PR touching only docs', 'pull_request', repository, ['docs/faq.md'], true, true, false],
      ['same-repo PR touching web', 'pull_request', repository, ['src/web/api.ts'], true, true, false],
      ['same-repo PR touching only server', 'pull_request', repository, ['src/server/index.ts'], false, false, false],
      ['fork PR touching only docs', 'pull_request', 'fork/metapi', ['docs/faq.md'], true, false, true],
      ['fork PR touching only web', 'pull_request', 'fork/metapi', ['src/web/api.ts'], true, false, false],
      ['push', 'push', undefined, null, true, false, true],
      ['workflow_dispatch', 'workflow_dispatch', undefined, null, true, false, true],
    ] as const)('routes a %s', (_scenario, eventName, headRepository, files, storybook, previewed, docsBuild) => {
      const outputs = lanesFor(files);
      const context = contextFor(eventName, headRepository, outputs);
      expect(jobs.storybook.needs).toBe('changes');
      expect(jobs['docs-build'].needs).toBe('changes');
      expect(evaluateIf(jobs.storybook.if!, context)).toBe(storybook);
      expect(preview).toHaveLength(2);
      for (const step of preview) expect(storybook && evaluateIf(step.if!, context)).toBe(previewed);
      expect(evaluateIf(jobs['docs-build'].if!, context)).toBe(docsBuild);
      // 同一次运行最多构建一次文档；docs 通道不为 false 时必须有一个 job 构建。
      const docsBuilds = Number(previewed) + Number(docsBuild);
      expect(docsBuilds).toBeLessThanOrEqual(1);
      if (outputs.docs !== 'false') expect(docsBuilds).toBe(1);
    });

    it('skips docs and Storybook builds only with an explicit false', () => {
      for (const [eventName, headRepository] of [['push', undefined], ['pull_request', 'fork/metapi']] as const) {
        const context = contextFor(eventName, headRepository, {});
        expect(evaluateIf(jobs.storybook.if!, context)).toBe(true);
        expect(evaluateIf(jobs['docs-build'].if!, context)).toBe(true);
      }
    });
  });

  it('keeps core checks independent of change detection and publishing exclusive to push', () => {
    for (const id of ['test-core', 'typecheck', 'qa-guards', 'audit']) {
      expect(jobs[id].if, id).toBeUndefined();
      expect(jobs[id].needs, id).toBeUndefined();
    }
    for (const id of ['publish-docker-arch', 'publish-docker']) {
      expect(jobs[id].if).toBe("github.event_name == 'push'");
    }
  });

  it('includes shared inputs in every lane', () => {
    const shared = [
      'package.json', 'package-lock.json', 'pnpm-lock.yaml', 'pnpm-workspace.yaml', '.nvmrc', '.env.test',
      'tsconfig*', 'vite.config.ts', 'vitest.config.ts', '.github/**', 'scripts/dev/**',
    ];
    for (const lane of lanes) {
      expect(patterns(lane), lane).toEqual(expect.arrayContaining(shared));
    }
  });

  it('checks Pages inputs and files excluded from push CI before merging', () => {
    const pages = load(readFileSync(resolve(process.cwd(), '.github/workflows/docs-pages.yml'), 'utf8')) as {
      on: { push: { paths: string[] } };
    };
    const paths = pages.on.push.paths;
    expect(paths.length).toBeGreaterThan(0);
    for (const path of new Set([...paths, ...on.push['paths-ignore']])) {
      // 目录模式要覆盖整个子树。把 docs/** 当文件名匹配会让 docs/* 误过。
      const covered = new Minimatch(path).hasMagic()
        ? patterns('docs').some((glob) => glob === path || (glob.endsWith('/**') && path.startsWith(glob.slice(0, -2))))
        : matches('docs', path);
      expect(covered, path).toBe(true);
    }
  });

  it.each([
    ['docs/.vitepress/config.ts', ['docs']],
    ['src/web/api.ts', ['web']],
    ['src/server/db/schema.ts', ['db', 'e2e']],
    ['package.json', lanes],
    ['.github/workflows/ci.yml', lanes],
    ['test/scripts/e2e/run-proxy-e2e.mjs', ['e2e']],
    ['tsconfig.desktop.json', lanes],
    ['src/desktop/main.ts', ['desktop']],
    ['electron-builder.yml', ['desktop']],
    ['src/server/index.ts', ['e2e']],
    ['src/shared/tokenRouteContract.js', ['web', 'e2e']],
    ['drizzle/meta/_journal.json', ['db', 'e2e']],
    ['scripts/runtime/database-state.mjs', ['desktop', 'db', 'e2e']],
  ] as const)('matches the expected lanes for %s', (path, expected) => {
    expect(lanes.filter((lane) => matches(lane, path))).toEqual(expected);
  });
});

describe('harness workflows', () => {
  const checkStep = jobs.required.steps.find((step) => step.env?.NEEDS_JSON === '${{ toJSON(needs) }}');

  it('always evaluates every other CI job exactly once in the required gate', () => {
    const gate = jobs.required;
    expect(gate.name).toBe('All required checks pass');
    expect(gate.if).toBe('always()');
    expect([gate.needs].flat().sort()).toEqual(Object.keys(jobs).filter((id) => id !== 'required').sort());
    expect(checkStep?.if).toBeUndefined();
    expect(checkStep?.shell).toBe('node {0}');
  });

  function checkJobs(input?: string) {
    if (!checkStep?.run) throw new Error('Missing job result check');
    return spawnSync(process.execPath, ['-'], {
      input: checkStep.run, encoding: 'utf8', env: { NEEDS_JSON: input },
    });
  }

  it.each([
    ['success', 0], ['skipped', 0], ['failure', 1], ['cancelled', 1], ['unknown', 1], [undefined, 1],
  ] as const)('作业结果为 %s 时，汇总退出码为 %i', (result, status) => {
    expect(checkJobs(JSON.stringify({ test: { result } })).status).toBe(status);
    const mixed = { build: { result: 'success' }, docs: { result: 'skipped' }, test: { result } };
    expect(checkJobs(JSON.stringify(mixed)).status).toBe(status);
  });

  it('报告所有未通过的作业，隐藏作业输出', () => {
    const result = checkJobs(JSON.stringify({
      qa: { result: 'failure', outputs: { info: 'unused' } }, e2e: { result: 'cancelled' },
    }));
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('qa: failure');
    expect(result.stderr).toContain('e2e: cancelled');
    expect(result.stdout + result.stderr).not.toContain('unused');
  });

  it.each([undefined, '', '   ', '{}', '[]', 'null', 'false', '{"unused":'])('拒绝空白或格式错误的结果 %s', (input) => {
    const result = checkJobs(input);
    expect(result.status).toBe(1);
    expect(result.stdout + result.stderr).not.toContain('unused');
  });

  it('uses the shared Node version for the build', () => {
    const setup = jobs.build.steps.find((step) => step.uses?.startsWith('actions/setup-node@'));
    expect(setup?.with?.['node-version']).toBe('${{ env.NODE_VERSION }}');
  });

  it('始终构建前后端，只在明确无关时跳过代理测试', () => {
    const { steps, needs } = jobs.build;
    expect(needs).toBe('changes');
    expect(jobs.build.if).toBeUndefined();
    const proxy = steps.findIndex((step) => step.run === 'npm run e2e:proxy');
    for (const target of ['server', 'web']) {
      expect(steps.slice(0, proxy).some((step) => !step.if && step.run?.includes(`npm run build:${target}`))).toBe(true);
    }
    checkLane(steps[proxy].if!, 'e2e');
    const upload = steps.find((step) => step.uses?.startsWith('actions/upload-artifact@'))!;
    expect(resolve(upload.with!.path)).toBe(parseOptions([]).report);
  });

  it('在常规 QA 中检查仓库边界', () => {
    expect(jobs['qa-guards'].steps).toContainEqual(expect.objectContaining({ run: 'npm run repo:drift-check' }));
  });
});
