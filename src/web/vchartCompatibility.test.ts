import { globSync, readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import ts from 'typescript';

const chartFiles = globSync('src/web/**/*.{js,jsx,ts,tsx,mjs,cjs,mts,cts}', {
  exclude: ['**/*.test.*', '**/*.d.ts', '**/test-utils/**'],
})
  .map((path) => ({ path, source: readFileSync(path, 'utf8') }))
  .filter(({ source }) => ts.preProcessFile(source, true, true).importedFiles
    .some(({ fileName }) => fileName.startsWith('@visactor/')));

describe('VChart compatibility guards', () => {
  it('loads the real VChart package through the test module pipeline', async () => {
    const charts = await import('@visactor/react-vchart');
    expect(charts.VChart).toBeDefined();
  }, 60_000);

  it.each(chartFiles)('$path should not use function formatter syntax', ({ source }) => {
    expect(source).not.toMatch(/formatter\s*:\s*\(/);
  });
});
