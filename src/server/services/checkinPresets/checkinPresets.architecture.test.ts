import { readFileSync } from 'node:fs';
import ts from 'typescript';
import { expect, it } from 'vitest';

it('keeps the preset catalogue and matcher independent of network and integration code', () => {
  const source = readFileSync(new URL('./catalogue.ts', import.meta.url), 'utf8');
  const { importedFiles } = ts.preProcessFile(source);
  expect(importedFiles.map(({ fileName }) => fileName)).toEqual(['../../../shared/platformIdentity.js']);
});
