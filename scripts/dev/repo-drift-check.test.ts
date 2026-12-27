import { createTempDir } from '../../src/server/test-fixtures/tempDir.js';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { beforeEach, describe, expect, it } from 'vitest';
import { formatRepoDriftReport, runRepoDriftCheck } from './repo-drift-check.js';

describe('repo drift check', () => {
  let root: string;
  const baseline = 'scripts/dev/repo-drift-baseline.json';
  beforeEach(() => { root = createTempDir('metapi-repo-drift-'); });

  function write(file: string, source: string) {
    const path = join(root, file);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, source);
  }

  it('合并后的平台只允许旧规则与介绍文案提及原标识', () => {
    write('src/server/services/bad.ts', "if (platform === 'anyrouter') send();");
    write('src/web/Bad.tsx', "const option = { value: 'AnyRouter' };");
    write('src/web/About.tsx', "const copy = '兼容 New API / AnyRouter / Sub2API';");
    write('src/server/services/alias.test.ts', "const alias = 'anyrouter';");
    expect(runRepoDriftCheck({ root }).violations.map(({ ruleId }) => ruleId))
      .toEqual(['merged-platform-alias', 'merged-platform-alias']);
  });

  it('要求事件写入显式提供 createdAt，允许属性简写并排除测试数据', () => {
    write('src/server/services/events.ts', [
      'db.insert(schema.events).values({ title: "createdAt" });',
      'tx.insert(schema.events).values({ createdAt: null });',
      'db.insert(events).values(values);',
      'db.insert(schema.events).values({ createdAt });',
      'tx.insert(schema.events).values({\n  createdAt: formatUtcSqlDateTime(new Date()),\n});',
      'db.insert(schema.settings).values({ key: "example" });',
    ].join('\n'));
    write('src/server/services/events.test.ts', 'db.insert(schema.events).values({});');
    expect(runRepoDriftCheck({ root }).violations.map(({ ruleId, line }) => [ruleId, line]))
      .toEqual([['event-created-at', 1], ['event-created-at', 2], ['event-created-at', 3]]);
  });

  it('检查服务端共享工具的定义归属，允许导入和注释', () => {
    write('src/server/shared/values.ts', 'export function isRecord(value: unknown) { return !!value; }');
    write('src/server/shared/wrong.ts', 'const cloneJson = <T>(value: T) => value;');
    write('src/server/services/bad.ts', 'export function\n asTrimmedString() { return ""; }');
    write('src/server/db/bad.ts', 'class Legacy { splitMigrationStatements() { return []; } }');
    write('src/server/routes/bad.ts', 'const isExactModelPattern = (value: string) => !!value;');
    write(
      'src/server/services/ok.ts',
      "import { isRecord } from '../shared/values.js';\n// function cloneJson() {}\nisRecord({});\nconst nowIso = new Date().toISOString();",
    );

    const report = runRepoDriftCheck({ root });
    expect(report.violations.map(({ ruleId, file }) => [ruleId, file])).toEqual([
      ['server-shared-helper-owner', 'src/server/db/bad.ts'],
      ['server-shared-helper-owner', 'src/server/routes/bad.ts'],
      ['server-shared-helper-owner', 'src/server/services/bad.ts'],
      ['server-shared-helper-owner', 'src/server/shared/wrong.ts'],
    ]);
  });

  it('检查前端共享工具的定义归属，旧名字在任何位置都不能再定义', () => {
    write('src/web/valueHelpers.ts', 'export function isRecord(value: unknown) { return !!value; }');
    write('src/web/pages/Bad.tsx', 'const pad2 = (value: number) => String(value).padStart(2, "0");');
    write('src/web/pages/Legacy.tsx', 'function toSafeNumber(value: unknown) { return Number(value); }');
    write('src/web/components/useRowLoading.ts', 'export function useRowLoading() { async function withRowLoading() {} return withRowLoading; }');
    write('src/web/pages/Ok.tsx', "import { isRecord } from '../valueHelpers.js';\n// function asTrimmedString() {}\nisRecord({});");
    write('src/web/styles.css', '.pad2 { color: red; }');

    const report = runRepoDriftCheck({ root });
    expect(report.violations.map(({ ruleId, file, line }) => [ruleId, file, line])).toEqual([
      ['web-shared-helper-owner', 'src/web/pages/Bad.tsx', 1],
      ['web-shared-helper-owner', 'src/web/pages/Legacy.tsx', 1],
    ]);
  });

  it('separates violations from tracked debt and renders their locations', () => {
    write('src/server/transformers/demo.ts', "import '../../routes/proxy/router.js';");
    write('src/server/proxy-core/surfaces/chatSurface.ts', 'const payload = await upstream.text();');
    write('src/server/proxy-core/surfaces/sharedSurface.ts', "import { router } from '../../routes/proxy/router.js';");
    write('src/web/pages/Accounts.tsx', "import { TokensPanel } from './Tokens.js';");

    const report = runRepoDriftCheck({ root });
    expect(report.violations.map(({ ruleId }) => ruleId).sort()).toEqual([
      'proxy-core-routes-proxy-import', 'proxy-surface-body-read', 'transformers-route-blind', 'web-page-to-page-import',
    ]);
    expect(report.trackedDebt).toEqual([]);
    const markdown = formatRepoDriftReport(report, 'markdown');
    expect(markdown).toContain('# Repo Drift Report');
    expect(markdown).toContain('## Violations');
    expect(markdown).toContain('## Tracked Debt');
    expect(markdown).toContain('src/web/pages/Accounts.tsx:1');
  });

  it('允许页面导入自身领域子目录下的组件且不计入债务', () => {
    write('src/web/pages/Accounts.tsx', "import { TokensPanel } from './tokens/TokensPanel.js';");
    const report = runRepoDriftCheck({ root });
    expect(report.violations).toEqual([]);
    expect(report.trackedDebt).toEqual([]);
  });

  it('按规则和路径核对白名单，收紧时删除已修复和已删除的文件，保留新增违规', () => {
    const id = 'web-page-to-page-import';
    const kept = 'src/web/pages/Kept.tsx';
    const fixed = 'src/web/pages/Fixed.tsx';
    const removed = 'src/web/pages/Removed.tsx';
    const added = 'src/web/pages/Added.tsx';
    write(baseline, JSON.stringify({ allowlistedFiles: { [id]: [kept, fixed, removed] } }));
    write(kept, "import './side-effect';\nimport X from './X';\nimport Y from './Y';");
    write(fixed, 'export default <select />;');
    write(added, "import X from './X';");
    const before = runRepoDriftCheck({ root });
    expect(before.trackedDebt.map(({ file }) => file)).toEqual([kept, kept]);
    expect(before.violations.filter(item => item.ruleId === 'drift-baseline-stale').map(item => item.file))
      .toEqual([fixed, removed]);
    const after = runRepoDriftCheck({ root, writeBaseline: true });
    expect(after.violations.map(item => item.file)).toEqual([fixed, added]);
    expect(JSON.parse(readFileSync(join(root, baseline), 'utf8'))).toEqual({
      tracked_debt: { [id]: 1 }, allowlistedFiles: { [id]: [kept] }, escapeHatches: {},
    });
    expect(runRepoDriftCheck({ root }).violations).toEqual(after.violations);
  });

  it.each([
    'await new Promise<void>(r => setTimeout(r, 0))',
    'new Promise((done, reject) => { const timer = window.setTimeout(() => { done(1); }, ms); })',
    'new Promise(function (finish) { return globalThis.setTimeout(function () { finish(); }, 2); })',
    "import { setTimeout } from 'node:timers/promises'; await setTimeout(2)",
    "import { setTimeout as delay } from 'node:timers/promises'; await (delay(ms))",
    "import * as timers from 'node:timers/promises'; await timers.setTimeout(5)",
    "const { setTimeout: wait } = require('node:timers/promises'); await wait(1)",
    "it('wait', async () => { const { setTimeout: delay } = require('node:timers/promises'); await delay(100); });",
    "it('wait', async () => { const timers = require('node:timers/promises'); await timers.setTimeout(100); });",
  ])('识别测试中的固定等待：%s', source => {
    write('test/server.spec.mts', '\n' + source);
    expect(runRepoDriftCheck({ root }).violations).toMatchObject([
      { ruleId: 'test-no-fixed-sleep', file: 'test/server.spec.mts', line: 2 },
    ]);
  });

  it('忽略独立定时器、失败超时、未等待的调用、同名字符串和非测试文件', () => {
    write('src/server/worker.ts', 'new Promise(r => setTimeout(r, 50))');
    write('scripts/worker.test.ts', `
      import { setImmediate, setTimeout as delay } from 'node:timers/promises';
      const sample = "new Promise(done => setTimeout(done, 1))";
      new Promise((resolve, reject) => { setTimeout(() => reject(), 2); resolve(); });
      new Promise(done => setTimeout((done) => done(), 1));
      setTimeout(callback, 1); delay(1); await setImmediate(); await setTimeout(1);
    `);
    expect(runRepoDriftCheck({ root }).violations).toEqual([]);
  });

  it('忽略被局部参数或变量遮蔽的定时器与渲染器命名空间', () => {
    write('src/web/shadow.test.tsx', `
      import { setTimeout as delay } from 'node:timers/promises';
      import * as timers from 'node:timers/promises';
      import * as ns from './test-utils/renderer.js';

      async function check(delay: () => Promise<void>, timers: { setTimeout: () => Promise<void> }) {
        await delay();
        await timers.setTimeout();
      }
      function render(ns: { renderWithAct: () => void }) {
        ns.renderWithAct();
      }
      async function unshadowed() {
        await delay(10);
      }
    `);
    expect(runRepoDriftCheck({ root }).violations).toMatchObject([
      { ruleId: 'test-no-fixed-sleep', file: 'src/web/shadow.test.tsx', line: 14 },
    ]);
  });

  it.each([
    'expect(node.props?.className).toContain("card")',
    'expect(node["style"].height).toBe("auto")',
    'expect(node.classList.contains("selected")).toBe(true)',
    'expect(items.every(x => window.getComputedStyle(x).display)).toBeTruthy()',
    'expect(node).not.toHaveClass("selected")',
    'await expect(node).resolves.toHaveStyle({ color: "red" })',
    'expect(node).toMatchObject({ style: {} })',
    'expect(color).toBe(other.style.color)',
    'expect(node).toHaveProperty("className")',
  ])('只在 Web 测试的断言中检查样式：%s', source => {
    write('src/web/example.spec.jsx', source);
    write('test/example.spec.jsx', source);
    expect(runRepoDriftCheck({ root }).violations).toMatchObject([
      { ruleId: 'web-test-no-style-assertion', file: 'src/web/example.spec.jsx' },
    ]);
  });

  it.each([
    "import { act } from 'react-test-renderer'",
    "import 'react-test-renderer'",
    "const renderer = require('react-test-renderer')",
    "vi.mock('react-test-renderer', () => ({}))",
    "await import('react-test-renderer')",
    "import { renderWithAct } from '../test-utils/renderer.js'",
    "import { collectText, renderWithAct as render } from '../../test-utils/renderer'",
    "import * as ns from './test-utils/renderer.js'; ns.renderWithAct(view)",
  ])('只在 Web 测试中禁止 react-test-renderer：%s', source => {
    write('src/web/pages/example.test.tsx', source);
    write('src/server/example.test.ts', source);
    expect(runRepoDriftCheck({ root }).violations).toMatchObject([
      { ruleId: 'web-test-no-react-test-renderer', file: 'src/web/pages/example.test.tsx' },
    ]);
  });

  it.each([
    "import { renderDom } from '../test-utils/renderer.js'",
    "import { renderDom as renderWithAct, collectText, flushMicrotasks } from '../test-utils/renderer'",
    "import * as ns from './test-utils/renderer.js'; ns.renderPage(view); other.renderWithAct(view)",
    "import { renderWithAct } from '../other/renderer.js'",
  ])('允许其他辅助导出和无关模块的同名方法：%s', source => {
    write('src/web/example.test.tsx', source);
    expect(runRepoDriftCheck({ root }).violations).toEqual([]);
  });

  it('忽略断言外的样式访问、普通字符串和不相关的包', () => {
    write('src/web/example.test.js', `
      node.className = 'active'; node.classList.add('selected'); node.style.color = 'red';
      getComputedStyle(node); helper.toHaveClass('active'); expect(node.textContent).toBe('className');
      const example = "require('react-test-renderer')";
      vi.mock('other'); require('react-test-renderer-extra'); log('react-test-renderer');
    `);
    expect(runRepoDriftCheck({ root }).violations).toEqual([]);
  });

  it('逐类统计类型关键字和真实注释，等于基线时在两种报告中显示债务', () => {
    const file = 'test/types.cts';
    write(file, `
      const x: any = foo as any;
      const y = <any>foo;
      type Rows = Map<string, any[]>;
      type Item = Promise<any>;
      const any = { any: "any" }; obj.any();
      // @ts-ignore
      f(/* @ts-expect-error */);
      /* eslint-disable no-console */
      // eslint-disable-next-line no-console
      console.log('test'); // eslint-disable-line
    `);
    write(baseline, JSON.stringify({ escapeHatches: {
      [file]: { any: 5, '@ts-ignore': 1, '@ts-expect-error': 1, 'eslint-disable': 3 },
    } }));
    const report = runRepoDriftCheck({ root });
    expect(report.violations).toEqual([]);
    expect(report.trackedDebt.map(item => item.message)).toEqual([
      'any: 5', '@ts-ignore: 1', '@ts-expect-error: 1', 'eslint-disable: 3',
    ]);
    for (const format of ['text', 'markdown'] as const) {
      const contents = formatRepoDriftReport(report, format);
      expect(contents).toContain('escape-hatch-ratchet: 1');
      expect(contents).toContain('test/types.cts:2');
      expect(contents).toContain('eslint-disable: 3');
    }
  });

  it('字符串、模板、正则和 JSX 文本中的注释指令不是逃生口', () => {
    write('src/web/messages.tsx', [
      'const msg = "// @ts-ignore";',
      'const s = `// @ts-expect-error ${msg} /* eslint-disable */`;',
      'const marker = /[//] @ts-ignore/;',
      'const el = <p>// @ts-ignore</p>;',
    ].join('\n'));
    expect(runRepoDriftCheck({ root }).violations).toEqual([]);
  });

  it('同一文件的计数不能相互抵消，写回只收紧、删除过期项且不批准新文件', () => {
    const file = 'src/a.ts';
    write(baseline, JSON.stringify({ escapeHatches: {
      'test/removed.ts': { any: 5 },
      [file]: { any: 1, '@ts-ignore': 3, 'eslint-disable': 1 },
    } }));
    write(file, 'let x: any = y as any; // @ts-ignore');
    write('scripts/new.mjs', '// @ts-expect-error');
    const before = runRepoDriftCheck({ root });
    expect(before.violations).toContainEqual(expect.objectContaining({
      file: 'test/removed.ts', ruleId: 'drift-baseline-stale',
    }));
    expect(before.violations.filter(item => item.file === file).map(item => item.message)).toEqual([
      expect.stringContaining('any: 1 → 2'),
      expect.stringMatching(/@ts-ignore: 3 → 1.*--write-baseline/),
      expect.stringMatching(/eslint-disable: 1 → 0.*--write-baseline/),
    ]);
    const after = runRepoDriftCheck({ root, writeBaseline: true });
    expect(after.violations).toMatchObject([
      { ruleId: 'escape-hatch-ratchet', file: 'scripts/new.mjs', message: expect.stringContaining('0 → 1') },
      { ruleId: 'escape-hatch-ratchet', file, message: expect.stringContaining('1 → 2') },
    ]);
    const contents = readFileSync(join(root, baseline), 'utf8');
    expect(JSON.parse(contents).escapeHatches).toEqual({ [file]: { any: 1, '@ts-ignore': 1 } });
    write(file, 'let x: any; // @ts-ignore');
    write('scripts/new.mjs', '');
    expect(runRepoDriftCheck({ root, writeBaseline: true }).violations).toEqual([]);
    expect(readFileSync(join(root, baseline), 'utf8')).toBe(contents);
  });

  it('扫描所有目标扩展名，排除生成物、第三方和未指定的目录', () => {
    const files = ['src/a.ts', 'src/b.tsx', 'test/c.cts', 'src/d.mts', 'scripts/e.mjs', 'test/f.cjs', 'src/g.js', 'src/h.jsx'];
    const ignored = ['src/server/db/generated/a.ts', 'scripts/dist/b.ts', 'test/node_modules/c.ts',
      'src/vendor/d.ts', 'other/f.ts', 'test/style.css'];
    for (const file of [...files, ...ignored]) write(file, '// @ts-ignore');
    const { violations } = runRepoDriftCheck({ root });
    expect(violations.map(item => item.file).sort()).toEqual(files.sort());
  });

  it('accepts custom properties assigned by React styles or a DOM style setter', () => {
    write('src/web/v2g/src/Chart.tsx', `const geometry = { '--plot-left': '1px' };
      element.style.setProperty('--marker', 'red');`);
    write('src/web/v2g/src/chart.css', '.chart { left: var(--plot-left); color: var(--marker); }');
    expect(runRepoDriftCheck({ root }).violations).toEqual([]);
  });

  it.each([
    ['web-page-to-page-import', 'src/web/v2g/src/pages/AccountsPage.tsx', "import TokensPage from './TokensPage';"],
    ['transformers-runtime-import', 'src/server/transformers/demo.ts', "export type { X }\nfrom '../../services/oauth/profile.js';", 3],
    ['transformers-runtime-import', 'src/server/transformers/demo.ts', "import('@services/tokenRouter.js');"],
    ['transformers-runtime-import', 'src/server/transformers/demo.ts', "import '../../proxy-core/executors/runtimeExecutor.js';"],
    ['transformers-runtime-import', 'src/server/transformers/demo.ts', 'import type { FastifyReply } from "fastify";'],
    ['proxy-route-accounting', 'src/server/routes/proxy/images.ts', 'await insertProxyLog(entry);'],
    ['route-refresh-workflow', 'src/server/routes/api/tokens.ts', "import { rebuildTokenRoutesFromAvailability as rebuild } from '../../services/modelService.js';"],
    ['verification-service-dependencies', 'src/server/services/accountVerificationDiagnostics.ts', "import { db } from '../db/index.js';"],
    ['account-route-network', 'src/server/routes/api/accounts.ts', "import { fetch } from 'undici';"],
    ['downstream-profile-registry', 'src/server/proxy-core/downstreamClientContext.ts', "import './cliProfiles/exampleProfile.js';"],
    ['server-drizzle-returning', 'src/server/services/account.ts', 'insert.values(row)\n.returning ();', 3],
    ['sqlite-insert-id-ownership', 'src/server/services/account.ts', 'const id = result.lastInsertRowid;'],
    ['mock-release-fixture-isolation', 'src/example.ts', "import('../test/fixtures/mock-release/mock-release-server.mjs');"],
    ['source-mojibake', 'src/example.test.ts', '// 娴嬮'],
    ['web-css-token', 'src/web/style.css', 'color: var(--missing);'],
    ['web-control-variant', 'src/web/Button.tsx', 'const button = <b className="badge-missing" />;'],
    ['web-native-select', 'src/web/Form.tsx', 'const input = <select />;'],
    ['site-configuration-service', 'src/server/routes/api/sites.ts', 'await db.update(\n  schema.sites);'],
    ['site-configuration-service', 'src/server/routes/api/sites.ts', 'analyzePrimarySiteUrl(url);'],
    ['proxy-route-protocol-import', 'src/server/routes/proxy/chat.ts', "import('../../transformers/shared/chatFormatsCore.js');"],
    ['account-login-route-import', 'src/server/services/accountLoginWorkflow.ts', "export { login } from '../routes/api/accounts.js';"],
    ['update-center-route-io', 'src/server/routes/api/updateCenter.ts', "import { readFile } from 'node:fs/promises';"],
    ['runtime-lock-nonblocking', 'scripts/runtime/runtime-state-async.mjs', 'Atomics.wait(buffer, 0, 0);'],
  ] satisfies [string, string, string, number?][])('reports %s in %s for %s', (ruleId, file, source, line = 2) => {
    write(file, '\n' + source);
    const { violations } = runRepoDriftCheck({ root });
    expect(violations).toMatchObject([{ ruleId, file, line, excerpt: ('\n' + source).split('\n')[line - 1].trim() }]);
  });

  it('resolves cross-file definitions, honors ownership and ignores test implementations', () => {
    write('src/web/index.css', ':root { --ink: black } .btn-small { color: var(--ink) }');
    write('src/web/Button.tsx', 'const label = <b className="btn-small" style={{ color: "var(--ink)" }} />;');
    write('src/web/theme.css', 'color: var(--optional, black);');
    write('src/web/Form.test.tsx', '<select className="btn-unknown" />');
    write('src/server/db/insert.ts', 'const id = info.lastInsertRowid;');
    write('src/server/db/schema.test.ts', 'await db.insert(schema.sites).returning();');
    write('src/server/transformers/demo.ts', "// import type { X } from 'fastify';\nimport { Y } from './normalized.js';");
    expect(runRepoDriftCheck({ root }).violations).toEqual([]);
  });

  it('scopes block function declarations to their block instead of shadowing outer imports', () => {
    write('src/example.test.ts', [
      "import { setTimeout as delay } from 'node:timers/promises';",
      'async function run() {',
      '  {',
      '    function delay() {}',
      '    await delay(10);',
      '  }',
      '  await delay(10);',
      '}',
    ].join('\n'));
    const { violations } = runRepoDriftCheck({ root });
    expect(violations).toMatchObject([{ ruleId: 'test-no-fixed-sleep', file: 'src/example.test.ts', line: 7 }]);
  });

  it('ignores locally shadowed require and preserves uninitialized var redeclarations', () => {
    write('src/example.test.ts', [
      "var { setTimeout } = require('node:timers/promises');",
      'var setTimeout;',
      'async function run(require: (id: string) => { setTimeout: (ms: number) => Promise<void> }) {',
      "  const { setTimeout: fake } = require('node:timers/promises');",
      '  await fake(10);',
      '  await setTimeout(10);',
      '}',
    ].join('\n'));
    const { violations } = runRepoDriftCheck({ root });
    expect(violations).toMatchObject([{ ruleId: 'test-no-fixed-sleep', file: 'src/example.test.ts', line: 6 }]);
  });

  it('hoists var declarations from for-loop initializers and top-level blocks', () => {
    write('src/example.test.ts', [
      "for (var { setTimeout } = require('node:timers/promises'); false;) {}",
      "{ var t = require('node:timers/promises'); }",
      'async function run() {',
      '  await setTimeout(10);',
      '  await t.setTimeout(10);',
      '}',
    ].join('\n'));
    const { violations } = runRepoDriftCheck({ root });
    expect(violations.map((v) => v.line)).toEqual([4, 5]);
  });

  it('resolves parameter default initializers in parameter scope without body shadowing', () => {
    write('src/web/example.test.ts', [
      "import * as ns from './test-utils/renderer.js';",
      'function check(render = ns.renderWithAct) {',
      '  const ns = { renderWithAct: () => {} };',
      '  return [render, ns.renderWithAct];',
      '}',
    ].join('\n'));
    const { violations } = runRepoDriftCheck({ root });
    expect(violations).toMatchObject([{ ruleId: 'web-test-no-react-test-renderer', file: 'src/web/example.test.ts', line: 2 }]);
  });

  it('resolves setTimeout and global objects lexically inside sleep promises', () => {
    write('src/example.test.ts', [
      'async function run() {',
      '  const setTimeout = (fn: () => void) => fn();',
      '  const obj = { setTimeout: (fn: () => void) => fn() };',
      '  await new Promise<void>(r => setTimeout(r, 10));',
      '  await new Promise<void>(r => obj.setTimeout(r, 10));',
      '  await new Promise<void>(r => globalThis.setTimeout(r, 10));',
      '}',
    ].join('\n'));
    const { violations } = runRepoDriftCheck({ root });
    expect(violations).toMatchObject([{ ruleId: 'test-no-fixed-sleep', file: 'src/example.test.ts', line: 6 }]);
  });
});
