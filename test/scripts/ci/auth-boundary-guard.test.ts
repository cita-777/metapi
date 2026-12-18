import { createTempDir } from '../../../src/server/test-fixtures/tempDir.js';
import { fileURLToPath } from 'node:url';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { describe, expect, it } from 'vitest';
import {
  ALLOW_FILE,
  compareBoundary,
  decideAuthBoundary,
  evaluateAuthBoundary,
  extractIsPublicApiRoute,
  extractTrustProxyPortion,
} from './auth-boundary-guard.mjs';

const desktop = readFileSync(join(process.cwd(), 'src/server/desktop.ts'), 'utf8');
const config = readFileSync(join(process.cwd(), 'src/server/config.ts'), 'utf8');

function writeTree(root: string, desktopBody: string) {
  mkdirSync(join(root, 'src/server/middleware'), { recursive: true });
  mkdirSync(join(root, 'src/server'), { recursive: true });
  writeFileSync(join(root, 'src/server/middleware/apiPath.ts'), 'export const api = 1;\n');
  writeFileSync(join(root, 'src/server/middleware/auth.ts'), 'export const auth = 1;\n');
  writeFileSync(join(root, 'src/server/desktop.ts'), desktopBody);
  writeFileSync(join(root, 'src/server/config.ts'), 'trustedProxies: parseCsvList(env.TRUSTED_PROXIES),\ntrustProxy: appConfig.trustedProxies.length > 0 ? appConfig.trustedProxies : false,\n');
}

describe('auth boundary guard', () => {
  it('extracts isPublicApiRoute and the trustProxy lines from main', () => {
    expect(extractIsPublicApiRoute(desktop)).toContain('export function isPublicApiRoute');
    expect(extractTrustProxyPortion(config)).toContain('trustProxy:');
    expect(extractTrustProxyPortion(config)).toContain('trustedProxies:');
  });

  it('requires an exact path and a nonempty reason for every changed boundary', () => {
    const base = {
      'src/server/middleware/apiPath.ts': 'same\n',
      'src/server/middleware/auth.ts': 'same\n',
      'src/server/desktop.ts': desktop,
      'src/server/config.ts': config,
    };
    const head = { ...base, 'src/server/middleware/auth.ts': 'changed\n' };
    const changes = compareBoundary(base, head);
    expect(changes.map((item: { id: string }) => item.id)).toEqual(['auth']);
    const auth = 'src/server/middleware/auth.ts';
    const api = 'src/server/middleware/apiPath.ts';
    for (const text of ['', '# only a comment\n\n', 'reviewed API rename', auth, auth + '.bak rename', api + ' rename']) {
      expect(decideAuthBoundary(changes, text).ok, text).toBe(false);
    }
    const entry = auth + ' review auth changes';
    expect(decideAuthBoundary(changes, entry).ok).toBe(true);
    const both = compareBoundary(base, { ...head, [api]: 'changed\n' });
    expect(decideAuthBoundary(both, entry)).toMatchObject({ ok: false, uncovered: [{ path: api }] });
    const approvals = entry + '\n' + api + ' rename';
    expect(decideAuthBoundary(both, approvals).ok).toBe(true);
    expect(decideAuthBoundary(both, approvals, entry).ok).toBe(false);
    expect(decideAuthBoundary([], entry, entry)).toMatchObject({ ok: true, allowed: false });
  });

  it('ignores inherited reasons even after reordering, duplication or whitespace edits', () => {
    const path = 'src/server/middleware/auth.ts';
    const original = path + ' review auth changes';
    const inherited = '# note\r\n  ' + path + '\t review   auth changes \r\n' + original;
    expect(decideAuthBoundary([{ path }], inherited, original + '\n# note').ok).toBe(false);
    expect(decideAuthBoundary([{ path }], path + ' new reason', original).ok).toBe(true);
  });

  it('checks reasons against the same base and head trees as the protected portions', () => {
    const root = createTempDir('metapi-auth-guard-');
    const base = join(root, 'base');
    const head = join(root, 'head');
    const body = 'export function isPublicApiRoute(url: string): boolean {\n  return false;\n}\n';
    writeTree(base, body);
    writeTree(head, body);
    const script = fileURLToPath(new URL('./auth-boundary-guard.mjs', import.meta.url));
    const run = () => spawnSync(process.execPath, [script, '--base-root', base, '--head-root', head], { encoding: 'utf8' });
    expect(run().status).toBe(0);
    writeTree(head, 'export function isPublicApiRoute(url: string): boolean {\n  return true;\n}\n');
    const changed = run();
    expect(changed.status).toBe(1);
    expect(changed.stdout).toContain('src/server/desktop.ts');
    expect(changed.stdout).not.toContain('return true');
    const entry = 'src/server/desktop.ts review public routes\n';
    mkdirSync(join(head, 'test/ci'), { recursive: true });
    writeFileSync(join(head, ALLOW_FILE), entry);
    expect(evaluateAuthBoundary({ baseRoot: base, headRoot: head }).ok).toBe(true);
    mkdirSync(join(base, 'test/ci'), { recursive: true });
    writeFileSync(join(base, ALLOW_FILE), entry);
    expect(evaluateAuthBoundary({ baseRoot: base, headRoot: head }).ok).toBe(false);
  });
});

it('keeps string and comment braces inside the auth boundary', () => {
  const source = "export function isPublicApiRoute(url: string): boolean { const marker = '}'; /* } */ return false; }";
  expect(extractIsPublicApiRoute(source)).toContain('return false;');
  expect(extractIsPublicApiRoute(source.replace('return false', 'return true'))).toContain('return true;');
});

it('reads git base from --root regardless of caller cwd and fails clearly on missing base', () => {
  const repo = createTempDir('metapi-auth-guard-repo-');
  const otherCwd = createTempDir('metapi-auth-guard-cwd-');
  const runGit = (...args: string[]) => {
    const res = spawnSync('git', args, { cwd: repo, encoding: 'utf8' });
    if (res.status !== 0) throw new Error(res.stderr || `git ${args.join(' ')} failed`);
    return res.stdout;
  };
  runGit('init', '-q');
  runGit('config', 'user.email', 'test@example.com');
  runGit('config', 'user.name', 'Test');
  const body = 'export function isPublicApiRoute(url: string): boolean {\n  return false;\n}\n';
  writeTree(repo, body);
  runGit('add', '.');
  runGit('-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null', 'commit', '-q', '-m', 'base');
  const baseSha = runGit('rev-parse', 'HEAD').trim();

  writeTree(repo, 'export function isPublicApiRoute(url: string): boolean {\n  return true;\n}\n');
  const script = fileURLToPath(new URL('./auth-boundary-guard.mjs', import.meta.url));
  const changed = spawnSync(process.execPath, [script, '--root', repo, '--base', baseSha], {
    cwd: otherCwd,
    encoding: 'utf8',
  });
  expect(changed.status).toBe(1);
  expect(changed.stdout).toContain('src/server/desktop.ts');

  expect(() => evaluateAuthBoundary({ root: repo, base: 'nonexistent-ref-12345' })).toThrow(
    /Cannot resolve git base "nonexistent-ref-12345"/,
  );
});
