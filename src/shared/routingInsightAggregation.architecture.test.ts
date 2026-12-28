import { readFileSync } from 'node:fs';
import ts from 'typescript';
import { expect, it } from 'vitest';
it('keeps the shared chart projection independent from database, server runtime and UI rendering', () => {
  const source = readFileSync(new URL('./routingInsightAggregation.ts', import.meta.url), 'utf8');
  const { outputText } = ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ESNext, module: ts.ModuleKind.ESNext } });
  expect(outputText).not.toMatch(/\b(?:import|require|fetch|window|document)\b/);
});
