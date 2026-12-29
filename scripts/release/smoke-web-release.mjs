import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { assertBuiltWebVersion } from './web-release.mjs';

export async function verifyServedWebRelease(origin, webDir, version) {
  const index = readFileSync(join(webDir, 'index.html'), 'utf8');
  assertBuiltWebVersion(index, version);
  for (const route of ['/', '/sites', '/accounts?segment=tokens', '/settings/notify', '/settings/import-export', '/playground', '/monitor']) {
    const page = await fetch(new URL(route, origin), { signal: AbortSignal.timeout(2000) });
    if (!page.ok || await page.text() !== index) throw new Error(`${route} does not serve the packaged web entry`);
  }
  const entry = index.match(/<script\b[^>]*\bsrc="(\/assets\/[^"/]+\.js)"/)?.[1];
  if (!entry) throw new Error('Packaged frontend module is missing');
  const asset = await fetch(new URL(entry, origin), { signal: AbortSignal.timeout(2000) });
  if (!asset.ok || !asset.headers.get('content-type')?.includes('javascript')
    || !readFileSync(join(webDir, entry)).equals(Buffer.from(await asset.arrayBuffer()))) {
    throw new Error(`${entry} does not serve the packaged frontend module`);
  }
}
