import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { Reporter } from 'vitest/node';
import { DEFAULT_PALETTE } from '../src/state/theme';
import { compare, key, type Entry, type Measurement, type Violation } from './ratchet';

const baselineFile = join(import.meta.dirname, 'invariants-baseline.json');
const reportFile = 'tmp/storybook-invariants.json';

type Cell = { mode: string; palette: string; size: string };

export function layoutReporter(matrix: Cell[]): Reporter {
  return {
    onTestRunEnd(modules, errors, reason) {
      const tests = modules.flatMap(module => [...module.children.allTests()]);
      const runs: Measurement[] = [];
      for (const test of tests) {
        const { measurement } = test.meta() as { measurement?: Measurement };
        if (measurement) runs.push(measurement);
      }
      const stories = new Set(runs.map(run => run.storyId));
      const complete = reason === 'passed' && !errors.length && runs.length === tests.length &&
        stories.size > 0 && runs.length === stories.size * matrix.length &&
        [...stories].every(id => matrix.every(cell => runs.some(run => run.storyId === id &&
          run.viewport === cell.size && run.theme === cell.mode && run.palette === cell.palette)));

      const violations: Violation[] = runs.flatMap(({ storyId, viewport, theme, palette, findings }) =>
        findings.map(item => ({ storyId, viewport, theme, palette, ...item })),
      ).sort((a, b) => key(a).localeCompare(key(b), 'en'));
      const baseline: Entry[] = JSON.parse(readFileSync(baselineFile, 'utf8'));
      const { added, removed, retained } = compare(baseline, violations);
      const checks = runs.reduce((n, run) => n + run.checks, 0);
      const summary = { complete, stories: stories.size, runs: runs.length, checks, violations: violations.length };
      const samples = runs.map(({ findings, ...sample }) => ({ ...sample, violations: findings.length }));
      writeFileSync(reportFile, JSON.stringify({ summary, samples, violations, added, removed }, null, 2) + '\n');
      console.log('Storybook 布局', summary, reportFile);
      if (!complete) {
        console.error('渲染失败或矩阵不完整，无法核对基线');
        process.exitCode = 1;
        return;
      }
      if (added.length) {
        console.error('新增违规', added.length, JSON.stringify(added[0]));
        process.exitCode = 1;
      }
      if (!removed.length) return;
      const tighten = process.env.STORYBOOK_TIGHTEN === '1';
      if (tighten && !added.length && matrix.every(cell => cell.palette === DEFAULT_PALETTE) &&
          removed.every(entry => stories.has(entry.storyId))) {
        const entries = retained.map(item => '  ' + JSON.stringify(item));
        writeFileSync(baselineFile, entries.length ? '[\n' + entries.join(',\n') + '\n]\n' : '[]\n');
        console.log('已移除消失的违规', removed.length);
        return;
      }
      console.error('基线违规已消失，请移除（npm run test:storybook:write）', removed.length, JSON.stringify(removed[0]));
      process.exitCode = 1;
    },
  };
}
