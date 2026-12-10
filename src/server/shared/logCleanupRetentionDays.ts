export function normalizeLogCleanupRetentionDays(value: unknown, fallback = 30): number {
  const parsed = Number(value);
  if (Number.isFinite(parsed) && parsed >= 1) return Math.trunc(parsed);

  if (Number.isFinite(fallback) && fallback >= 1) return Math.trunc(fallback);

  return 30;
}
