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
    write(baseline, JSON.stringify({ allowlistedFiles: { 'web-page-to-page-import': ['src/web/pages/Accounts.tsx'] } }));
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
      tracked_debt: { [id]: 1 }, allowlistedFiles: { [id]: [kept] },
    });
    expect(runRepoDriftCheck({ root }).violations).toEqual(after.violations);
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
});
