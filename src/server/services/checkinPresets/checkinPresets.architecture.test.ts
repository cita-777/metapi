import { readFileSync } from 'node:fs';
import ts from 'typescript';
import { expect, it } from 'vitest';

it('keeps the preset catalogue and matcher independent of network and integration code', () => {
  const source = readFileSync(new URL('./catalogue.ts', import.meta.url), 'utf8');
  const { importedFiles } = ts.preProcessFile(source);
  expect(importedFiles.map(({ fileName }) => fileName)).toEqual(['../../../shared/platformIdentity.js', './forkPresets.js', './manualPresets.js']);
});

it('keeps fork and manual definitions independent of network and persistence code', () => {
  for (const file of ['forkPresets.ts', 'manualPresets.ts']) {
    const source = readFileSync(new URL(`./${file}`, import.meta.url), 'utf8');
    expect(ts.preProcessFile(source).importedFiles.map(({ fileName }) => fileName)).toEqual(['./catalogue.js']);
    expect(source).not.toMatch(/\b(?:fetch|requestPreset)\s*\(/);
  }
});

it('keeps detection GET-only on the shared transport and persistence outside the engine', () => {
  const source = readFileSync(new URL('./detection.ts', import.meta.url), 'utf8');
  const { importedFiles } = ts.preProcessFile(source);
  expect(importedFiles.map(({ fileName }) => fileName).sort()).toEqual([
    '../../../shared/checkinDetection.js', '../../../shared/platformIdentity.js', './catalogue.js', './transport.js',
  ].sort());
  expect(source).not.toMatch(/['"]POST['"]|fetch\s*\(/);
  const engine = readFileSync(new URL('./engine.ts', import.meta.url), 'utf8');
  expect(ts.preProcessFile(engine).importedFiles.map(({ fileName }) => fileName)).toContain('./transport.js');
  expect(engine).not.toMatch(/from ['"]undici|fetch\s*\(/);
});
