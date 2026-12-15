import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { z } from 'zod';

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
});

export function classifyDrift(root: string, matches: DriftMatch[], writeBaseline: boolean) {
  const path = resolve(root, 'scripts/dev/repo-drift-baseline.json');
  const original = existsSync(path) ? readFileSync(path, 'utf8') : undefined;
  const baseline = baselineSchema.parse(original ? JSON.parse(original) : {});
  const violations: DriftFinding[] = [];
  const trackedDebt: DriftFinding[] = [];
  const allowed = new Map(Object.entries(baseline.allowlistedFiles).map(([id, files]) => [id, new Set(files)]));
  const observed = new Map<string, Set<string>>();
  for (const match of matches) {
    if (allowed.get(match.ruleId)?.has(match.file)) {
      const files = observed.get(match.ruleId) ?? new Set<string>();
      files.add(match.file);
      observed.set(match.ruleId, files);
      trackedDebt.push({ ...match, severity: 'tracked_debt' });
    } else {
      violations.push({ ...match, severity: 'violation' });
    }
  }

  for (const [ruleId, files] of allowed) {
    for (const file of files) {
      if (!observed.get(ruleId)?.has(file) && !writeBaseline) {
        violations.push({
          ruleId: 'drift-baseline-stale', severity: 'violation', file, line: 1, excerpt: ruleId,
          message: `${ruleId} 已无命中，请运行 --write-baseline 从基线删除此项`,
        });
      }
    }
  }
  if (writeBaseline && original !== undefined) {
    const entries = [...observed].sort(([a], [b]) => a.localeCompare(b, 'en'));
    const next = JSON.stringify({
      tracked_debt: Object.fromEntries(entries.map(([id, files]) => [id, files.size])),
      allowlistedFiles: Object.fromEntries(entries.map(([id, files]) => [id, [...files].sort()])),
    }, null, 2) + '\n';
    if (next !== original) writeFileSync(path, next);
  }
  return { violations, trackedDebt };
}
