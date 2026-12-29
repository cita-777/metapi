import { resolve } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';
import { assertBuiltWebVersion } from './web-release.mjs';

import {
  assertNativeBuildTarget,
  normalizeArch,
  normalizeVersion,
  parseArgs,
  stageServerDist,
  stageServerDependencies,
} from './build-server-bundle.mjs';

describe('server release bundle builder', () => {
  it('normalizes only the supported release versions and architectures', () => {
    expect(normalizeVersion('v2.2.3')).toBe('2.2.3');
    expect(normalizeVersion('v2.0.1-dev.10')).toBe('2.0.1-dev.10');
    expect(normalizeArch('x86_64')).toBe('amd64');
    expect(normalizeArch('aarch64')).toBe('arm64');
    expect(() => normalizeVersion('v1.4.0')).toThrow(/No web entry/);
    expect(() => normalizeVersion('2.2.3-rc.1')).toThrow();
    expect(() => normalizeVersion('02.2.3')).toThrow();
    expect(() => normalizeArch('armv7')).toThrow();
  });

  it('parses an explicit architecture and cross-build inspection flag', () => {
    expect(parseArgs(['--version', '2.2.3', '--arch', 'arm64', '--out-dir', '/tmp/metapi-release', '--allow-cross-arch'])).toMatchObject({
      version: '2.2.3',
      arch: 'arm64',
      outDir: resolve('/tmp/metapi-release'),
      allowCrossArch: true,
    });
  });

  it('rejects a mismatched bundle version before staging', () => {
    const { version } = JSON.parse(readFileSync('package.json', 'utf8'));
    const otherVersion = version === '2.0.0' ? '2.0.1' : '2.0.0';
    const result = spawnSync(process.execPath, ['scripts/release/build-server-bundle.mjs', '--version', otherVersion], { encoding: 'utf8' });
    expect(result.status).toBe(1);
    expect(result.stderr).toContain(`--version ${otherVersion} does not match package.json version ${version}`);
  });

  it('rejects missing and stale prebuilt web entries', () => {
    const html = '<head><meta name="metapi-release-version" content="2.0.0-dev.1"></head>';
    expect(() => assertBuiltWebVersion(html, '2.0.0-dev.1')).not.toThrow();
    expect(() => assertBuiltWebVersion(html, '2.0.0')).toThrow(/build:web/);
    expect(() => assertBuiltWebVersion(html, '1.4.0')).toThrow(/No web entry/);
    expect(() => assertBuiltWebVersion('<head></head>', '2.0.0')).toThrow(/build:web/);
  });

  it('requires native Linux builds unless inspection mode is explicit', () => {
    vi.stubEnv('METAPI_ALLOW_CROSS_ARCH_BUILD', '');
    try {
      const nativeArch = normalizeArch(process.arch);
      const otherArch = nativeArch === 'arm64' ? 'amd64' : 'arm64';
      expect(() => assertNativeBuildTarget(otherArch, true, 'darwin')).not.toThrow();
      expect(() => assertNativeBuildTarget(nativeArch, false, 'darwin')).toThrow(/built on Linux/);
      expect(() => assertNativeBuildTarget(nativeArch, false, 'linux')).not.toThrow();
      expect(() => assertNativeBuildTarget(otherArch, false, 'linux')).toThrow(/native host architecture/);
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it('先构建演示版再打服务器包时只带正式网页和服务端', () => {
    const dir = mkdtempSync(resolve(tmpdir(), 'metapi-dist-'));
    try {
      const source = resolve(dir, 'dist');
      const target = resolve(dir, 'staged');
      for (const file of ['desktop/main.js', 'web-demo/mockServiceWorker.js', 'web/index.html',
        'server/index.js', 'server/index.d.ts', 'shared/extra.js', 'old-web/index.html']) {
        mkdirSync(resolve(source, file, '..'), { recursive: true });
        writeFileSync(resolve(source, file), file);
      }
      stageServerDist(source, target);
      expect(readdirSync(target).sort()).toEqual(['server', 'web']);
      expect(readdirSync(resolve(target, 'server'))).toEqual(['index.js']);
      expect(readFileSync(resolve(target, 'web/index.html'), 'utf8')).toBe('web/index.html');
      writeFileSync(resolve(source, 'web/mockServiceWorker.js'), '');
      expect(() => stageServerDist(source, resolve(dir, 'mixed'))).toThrow(/Demo frontend/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('工作树复用依赖目录时只清理包内链接，保留原工作树的工具', () => {
    const dir = mkdtempSync(resolve(tmpdir(), 'metapi-staged-deps-'));
    try {
      const shared = resolve(dir, 'shared');
      const worktree = resolve(dir, 'node_modules');
      const staged = resolve(dir, 'staged');
      mkdirSync(resolve(shared, 'module'), { recursive: true });
      writeFileSync(resolve(shared, 'module/index.js'), 'ok');
      symlinkSync(resolve(shared, 'module'), resolve(shared, 'shortcut'), 'junction');
      symlinkSync(shared, worktree, 'junction');

      stageServerDependencies(worktree, staged);
      expect(readFileSync(resolve(worktree, 'shortcut/index.js'), 'utf8')).toBe('ok');
      expect(readdirSync(staged)).toEqual(['module']);
      writeFileSync(resolve(staged, 'module/index.js'), 'staged');
      expect(readFileSync(resolve(shared, 'module/index.js'), 'utf8')).toBe('ok');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('rebuilds native dependencies without test extensions', () => {
    const builderSource = readFileSync(new URL('./build-server-bundle.mjs', import.meta.url), 'utf8');
    expect(builderSource).toContain("['rebuild', 'better-sqlite3'");
    expect(builderSource).toContain("test_extension.node");
  });
});
