import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { z } from 'zod';
import { escapeKinds, type EscapeLines } from './repo-drift-escape-hatches.js';

export type DriftMatch = {
  ruleId: string;
  file: string;
  line: number;
  message: string;
  excerpt: string;
};

export type DriftFinding = DriftMatch & { severity: 'violation' | 'tracked_debt' };

const baselineSchema = z.strictObject({
  // 汇总只用于评审，豁免必须在对应规则的文件列表里。
  tracked_debt: z.record(z.string(), z.int().nonnegative()).optional(),
  allowlistedFiles: z.record(z.string(), z.array(z.string())).default({}),
  escapeHatches: z.record(z.string(), z.partialRecord(z.enum(escapeKinds), z.int().positive())).default({}),
});

const ratchet = 'escape-hatch-ratchet';

export function filesByRule(matches: DriftMatch[]) {
  const groups = new Map<string, Set<string>>();
  for (const { ruleId, file } of matches) {
    const files = groups.get(ruleId) ?? new Set<string>();
    files.add(file);
    groups.set(ruleId, files);
  }
  return groups;
}

export function classifyDrift(
  root: string, matches: DriftMatch[], escapeHatches: Map<string, EscapeLines>, writeBaseline: boolean,
) {
  const path = resolve(root, 'scripts/dev/repo-drift-baseline.json');
  const original = existsSync(path) ? readFileSync(path, 'utf8') : undefined;
  const baseline = baselineSchema.parse(original === undefined ? {} : JSON.parse(original));
  const violations: DriftFinding[] = [];
  const trackedDebt: DriftFinding[] = [];
  const allowed = new Map(Object.entries(baseline.allowlistedFiles).map(([id, files]) => [id, new Set(files)]));
  for (const match of matches) {
    if (allowed.get(match.ruleId)?.has(match.file)) {
      trackedDebt.push({ ...match, severity: 'tracked_debt' });
    } else {
      violations.push({ ...match, severity: 'violation' });
    }
  }

  function stale(ruleId: string, file: string) {
    if (writeBaseline) return;
    violations.push({
      ruleId: 'drift-baseline-stale', severity: 'violation', file, line: 1, excerpt: ruleId,
      message: `${ruleId} 已无命中，请运行 --write-baseline 从基线删除此项`,
    });
  }
  const observed = filesByRule(trackedDebt);
  for (const [ruleId, files] of allowed) {
    for (const file of files) {
      if (!observed.get(ruleId)?.has(file)) stale(ruleId, file);
    }
  }
  const tightened: typeof baseline.escapeHatches = {};
  for (const file of Object.keys(baseline.escapeHatches).sort()) {
    if (!escapeHatches.has(file)) stale(ratchet, file);
  }
  for (const file of [...escapeHatches.keys()].sort()) {
    const lines = escapeHatches.get(file)!;
    for (const kind of escapeKinds) {
      const previous = baseline.escapeHatches[file]?.[kind] ?? 0;
      const positions = lines[kind] ?? [];
      const actual = positions.length;
      if (!previous && !actual) continue;
      const retained = Math.min(previous, actual);
      if (retained) (tightened[file] ??= {})[kind] = retained;
      const location = { ruleId: ratchet, file, line: positions[previous] ?? positions[0] ?? 1, excerpt: kind };
      if (actual > previous || (actual < previous && !writeBaseline)) {
        const hint = actual < previous ? '，请运行 --write-baseline 收紧基线' : '，超过基线';
        violations.push({ ...location, severity: 'violation', message: `${kind}: ${previous} → ${actual}${hint}` });
      } else if (actual) {
        trackedDebt.push({ ...location, severity: 'tracked_debt', message: `${kind}: ${actual}` });
      }
    }
  }
  if (writeBaseline && original !== undefined) {
    const entries = [...observed].sort(([a], [b]) => a.localeCompare(b, 'en'));
    const ratchetFiles = Object.keys(tightened).length;
    const next = JSON.stringify({
      tracked_debt: {
        ...(ratchetFiles ? { [ratchet]: ratchetFiles } : {}),
        ...Object.fromEntries(entries.map(([id, files]) => [id, files.size])),
      },
      allowlistedFiles: Object.fromEntries(entries.map(([id, files]) => [id, [...files].sort()])),
      escapeHatches: tightened,
    }, null, 2) + '\n';
    if (next !== original) writeFileSync(path, next);
  }
  return { violations, trackedDebt };
}
