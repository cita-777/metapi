import { readFileSync, readdirSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';

const webRoot = join(process.cwd(), 'src/web');
function sources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    return entry.isDirectory() ? sources(path) : /\.(?:tsx?|css)$/.test(entry.name) && !/\.test\./.test(entry.name) ? [path] : [];
  });
}
const files = sources(webRoot).map((path) => ({ path: relative(webRoot, path), source: readFileSync(path, 'utf8') }));
const css = readFileSync(join(webRoot, 'index.css'), 'utf8');

describe('shared presentation contracts', () => {
  it('resolves every CSS token reference without a fallback', () => {
    const defined = new Set(files.flatMap(({ source }) => [...source.matchAll(/(--[\w-]+)\s*:/g)].map((match) => match[1])));
    const missing = files.flatMap(({ path, source }) => [...source.matchAll(/var\((--[\w-]+)\s*\)/g)]
      .filter((match) => !defined.has(match[1])).map((match) => `${path}: ${match[1]}`));
    expect(missing).toEqual([]);
  });

  it('uses defined button and badge variants in product code', () => {
    const defined = new Set([...css.matchAll(/\.((?:btn|badge)-[\w-]+)/g)].map((match) => match[1]));
    const missing = files.filter(({ path }) => path.endsWith('.tsx')).flatMap(({ path, source }) =>
      [...source.matchAll(/\b((?:btn|badge)-[a-z][a-z-]*)\b/g)]
        .filter((match) => !defined.has(match[1])).map((match) => `${path}: ${match[1]}`));
    expect([...new Set(missing)]).toEqual([]);
  });

  it('keeps product selects on the shared control', () => {
    expect(files.filter(({ path, source }) => path.endsWith('.tsx') && /<select\b/.test(source)).map(({ path }) => path)).toEqual([]);
  });
});
