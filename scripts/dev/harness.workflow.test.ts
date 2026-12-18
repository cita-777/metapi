import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { load } from 'js-yaml';
import { minimatch } from 'minimatch';
import { parseOptions } from '../../test/scripts/e2e/run-proxy-e2e.mjs';

type Step = { id?: string; if?: string; uses?: string; run?: string; with?: Record<string, string> };
type Job = {
  name: string;
  if?: string;
  needs?: string | string[];
  steps: Step[];
  outputs?: Record<string, string>;
  permissions?: Record<string, string>;
};
const ciWorkflow = readFileSync(resolve(process.cwd(), '.github/workflows/ci.yml'), 'utf8');
const { on, jobs } = load(ciWorkflow) as { on: Record<string, unknown>; jobs: Record<string, Job> };

// 只支持 ci.yml 的 if 用到的子集：属性路径、字符串字面量、==、!=、&&、|| 和括号。遇到其他语法直接报错。
function evaluateIf(expression: string, context: Record<string, unknown>): boolean {
  const raw = expression.match(/\s*(?:\|\||&&|==|!=|\(|\)|'[^']*'|[A-Za-z_][\w.-]*)\s*/gy) ?? [];
  if (raw.join('') !== expression) throw new Error(`Unsupported expression: ${expression}`);
  const tokens = raw.map((token) => token.trim());
  let index = 0;
  const operand = (): unknown => {
    const token = tokens[index++];
    if (token === '(') {
      const value = either();
      if (tokens[index++] !== ')') throw new Error(`Unbalanced expression: ${expression}`);
      return value;
    }
    if (token?.startsWith("'")) return token.slice(1, -1);
    if (!token || !/^[A-Za-z_]/.test(token)) throw new Error(`Unexpected token in: ${expression}`);
    return token.split('.').reduce<unknown>((value, key) => (value as Record<string, unknown> | undefined)?.[key], context);
  };
  const compare = (): unknown => {
    const left = operand();
    const operator = tokens[index];
    if (operator !== '==' && operator !== '!=') return left;
    index++;
    return (left === operand()) === (operator === '==');
  };
  const both = (): unknown => {
    let value = compare();
    while (tokens[index] === '&&') { index++; const right = compare(); value = value && right; }
    return value;
  };
  const either = (): unknown => {
    let value = both();
    while (tokens[index] === '||') { index++; const right = both(); value = value || right; }
    return value;
  };
  const result = either();
  if (index !== tokens.length) throw new Error(`Trailing tokens in: ${expression}`);
  return Boolean(result);
}

describe('CI change lanes', () => {
  const lanes = ['server', 'web', 'desktop', 'db', 'e2e', 'docs'];
  const filter = jobs.changes.steps.find((step) => step.id === 'filter')!;
  const rules = load(filter.with!.filters) as Record<string, unknown[]>;
  // 展开 filters 内的 YAML 锚点。当前规则只使用正向的 * 和 **。
  const patterns = (lane: string) => rules[lane].flat(Infinity) as string[];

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
    expect(filter.if).toBe("github.event_name == 'pull_request' && github.event.pull_request.changed_files <= 3000");
    for (const lane of lanes) {
      expect(jobs.changes.outputs?.[lane]).toBe(`\${{ steps.filter.outputs.${lane} || 'true' }}`);
    }
  });

  it.each([
    ['schema-mysql', 'db'], ['schema-postgres', 'db'], ['e2e-proxy', 'e2e'],
    ['build-desktop', 'desktop'],
  ])('skips %s only with an explicit false from %s', (id, lane) => {
    expect(jobs[id].needs).toBe('changes');
    expect(jobs[id].if).toBe(`needs.changes.outputs.${lane} != 'false'`);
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
      files === null || files.some((path) => patterns(lane).some((glob) => minimatch(path, glob, { dot: true }))),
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
    for (const id of ['test-core', 'typecheck', 'repo-drift', 'qa-guards', 'build-web', 'build-server', 'schema-sqlite', 'audit']) {
      expect(jobs[id].if, id).toBeUndefined();
      expect(jobs[id].needs, id).toBeUndefined();
    }
    for (const id of ['publish-docker-arch', 'publish-docker']) {
      expect(jobs[id].if).toBe("github.event_name == 'push'");
    }
  });

  it('includes shared inputs in every lane and all server inputs in e2e', () => {
    const shared = [
      'package.json', 'package-lock.json', 'pnpm-lock.yaml', 'pnpm-workspace.yaml', '.nvmrc', '.env.test',
      'tsconfig*', 'vite.config.ts', 'vitest.config.ts', '.github/**', 'scripts/dev/**',
    ];
    for (const lane of lanes) {
      expect(patterns(lane), lane).toEqual(expect.arrayContaining(shared));
    }
    expect(patterns('e2e')).toEqual(expect.arrayContaining(patterns('server')));
    expect(patterns('docs')).toEqual(expect.arrayContaining([
      'docs/**', 'README.md', 'README_CN.md', 'CONTRIBUTING.md', 'SECURITY.md',
      'CODE_OF_CONDUCT.md', '.github/workflows/docs-pages.yml',
    ]));
  });

  it.each([
    ['docs/.vitepress/config.ts', ['docs']],
    ['src/web/api.ts', ['web']],
    ['src/server/db/schema.ts', ['server', 'db', 'e2e']],
    ['package.json', lanes],
    ['.github/workflows/ci.yml', lanes],
    ['test/scripts/e2e/run-proxy-e2e.mjs', ['e2e']],
    ['tsconfig.desktop.json', lanes],
    ['src/desktop/main.ts', ['desktop']],
    ['electron-builder.yml', ['desktop']],
    ['src/server/index.ts', ['server', 'e2e']],
    ['src/shared/tokenRouteContract.js', ['server', 'web', 'e2e']],
    ['drizzle/meta/_journal.json', ['server', 'db', 'e2e']],
    ['scripts/runtime/database-state.mjs', ['server', 'desktop', 'db', 'e2e']],
  ] as const)('matches the expected lanes for %s', (path, expected) => {
    const matches = lanes.filter((lane) => patterns(lane).some((glob) => minimatch(path, glob, { dot: true })));
    expect(matches).toEqual(expected);
  });
});

describe('harness workflows', () => {
  it('always evaluates every other CI job exactly once in the required gate', () => {
    const gate = jobs.required;
    expect(gate.name).toBe('All required checks pass');
    expect(gate.if).toBe('always()');
    expect([gate.needs].flat().sort()).toEqual(Object.keys(jobs).filter((id) => id !== 'required').sort());
    expect(gate.steps).toContainEqual(expect.objectContaining({
      run: 'node test/scripts/ci/required-checks-gate.mjs',
      env: { NEEDS_JSON: '${{ toJSON(needs) }}' },
    }));
  });

  it.each(['required', 'e2e-proxy'])('uses the shared Node version in %s', (id) => {
    const setup = jobs[id].steps.find((step) => step.uses?.startsWith('actions/setup-node@'));
    expect(setup?.with?.['node-version']).toBe('${{ env.NODE_VERSION }}');
  });

  it('runs the local proxy suite and always uploads its default report for seven days', () => {
    const { steps } = jobs['e2e-proxy'];
    expect(steps.some((step) => step.run === 'npm run e2e:proxy')).toBe(true);
    const upload = steps.find((step) => step.uses?.startsWith('actions/upload-artifact@'));
    expect(upload).toMatchObject({ if: 'always()', with: { 'retention-days': 7 } });
    expect(resolve(upload!.with!.path)).toBe(parseOptions([]).report);
  });

  it('keeps repo drift checks wired into ci and scheduled reporting', () => {
    const driftWorkflow = readFileSync(resolve(process.cwd(), '.github/workflows/harness-drift-report.yml'), 'utf8');

    expect(ciWorkflow).toContain('name: Repo Drift Check');
    expect(ciWorkflow).toContain('npm run repo:drift-check');
    expect(ciWorkflow).toContain('name: Test Core');
    expect(ciWorkflow).toContain('name: Build Web');
    expect(ciWorkflow).toContain('name: Typecheck');

    expect(driftWorkflow).toContain('schedule:');
    expect(driftWorkflow).toContain('workflow_dispatch:');
    expect(driftWorkflow).toContain('npm run repo:drift-check -- --format markdown --output tmp/repo-drift-report.md --report-only');
    expect(driftWorkflow).toMatch(/actions\/upload-artifact@[0-9a-f]{40}\s+# v\d+/);
    expect(driftWorkflow).toContain('repo-drift-report');
  });
});
