import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect, it, vi } from 'vitest';
import { verifyServedWebRelease } from './smoke-web-release.mjs';

it('核对活动包的首页、深链接和入口 JS 字节', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'metapi-served-web-'));
  const version = '2.0.0-dev.1';
  const index = `<head><meta name="metapi-release-version" content="${version}"><script type="module" src="/assets/app.js"></script></head>`;
  const js = 'console.log("active release");';
  const paths: string[] = [];
  let servedJs = js;
  const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (url) => {
    const { pathname, search } = new URL(String(url));
    const path = pathname + search;
    paths.push(path);
    if (path === '/assets/app.js') return new Response(servedJs, { headers: { 'content-type': 'text/javascript' } });
    return new Response(index, { headers: { 'content-type': 'text/html' } });
  });
  try {
    mkdirSync(join(dir, 'assets'));
    writeFileSync(join(dir, 'index.html'), index);
    writeFileSync(join(dir, 'assets/app.js'), js);
    await verifyServedWebRelease('http://localhost', dir, version);
    expect(paths).toEqual(['/', '/sites', '/accounts?segment=tokens', '/settings/notify', '/settings/import-export', '/playground', '/monitor', '/assets/app.js']);
    servedJs = 'console.log("previous release");';
    await expect(verifyServedWebRelease('http://localhost', dir, version)).rejects.toThrow('/assets/app.js');
    await expect(verifyServedWebRelease('http://localhost', dir, '2.0.0')).rejects.toThrow(/version 2.0.0/);
    writeFileSync(join(dir, 'index.html'), index.replace(version, '1.4.0'));
    await expect(verifyServedWebRelease('http://localhost', dir, '1.4.0')).rejects.toThrow(/No web entry/);
  } finally {
    fetchMock.mockRestore();
    rmSync(dir, { recursive: true, force: true });
  }
});
