import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { smokePackagedBackend } from './smokePackagedBackend.mjs';

describe('desktop package scripts', () => {
  it('rebuilds the app and forwards package:desktop target flags to electron-builder', () => {
    const packageJson = JSON.parse(
      readFileSync(resolve(process.cwd(), 'package.json'), 'utf8'),
    ) as { scripts?: Record<string, string> };

    const scripts = packageJson.scripts || {};
    const packageDesktop = scripts['package:desktop'] || '';
    const packageDesktopIntel = scripts['package:desktop:mac:intel'] || '';
    const distDesktop = scripts['dist:desktop'] || '';
    const distDesktopIntel = scripts['dist:desktop:mac:intel'] || '';

    expect(
      packageDesktop === 'npm run dist:desktop --' || packageDesktop.includes('npm run build'),
    ).toBe(true);
    expect(
      packageDesktopIntel === 'npm run dist:desktop:mac:intel --' || packageDesktopIntel.includes('npm run build'),
    ).toBe(true);
    expect(distDesktop).toContain('npm run build');
    expect(distDesktopIntel).toContain('npm run build');
  });
  it('includes runtime modules imported by the packaged unbundled backend', () => {
    const config = readFileSync('electron-builder.yml', 'utf8');
    expect(config).toContain('scripts/runtime/**/*.mjs');
  });

  it.each(['web-demo/index.html', 'web/mockServiceWorker.js'])('拒绝混入演示文件的桌面包 %s', async (asset) => {
    const resources = mkdtempSync(resolve(tmpdir(), 'metapi-desktop-demo-'));
    try {
      const dist = resolve(resources, 'app/dist');
      mkdirSync(resolve(dist, 'server'), { recursive: true });
      writeFileSync(resolve(dist, 'server/index.js'), '');
      mkdirSync(resolve(dist, asset, '..'), { recursive: true });
      writeFileSync(resolve(dist, asset), '');
      await expect(smokePackagedBackend({ resources, executable: process.execPath })).rejects.toThrow(/Demo frontend/);
    } finally {
      rmSync(resources, { recursive: true, force: true });
    }
  });
});
