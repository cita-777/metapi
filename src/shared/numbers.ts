export function asFiniteNumber(value: unknown): number | undefined;
export function asFiniteNumber(value: unknown, fallback: null): number | null;
export function asFiniteNumber(value: unknown, fallback: number): number;
export function asFiniteNumber(value: unknown, fallback?: number | null): number | null | undefined {
  return typeof value === 'number' && Number.isFinite(value) ? value : fallback;
}

export function parseFiniteNumber(value: unknown): number | undefined {
  if (typeof value === 'string' && value.trim().length > 0) return asFiniteNumber(Number(value));
  return asFiniteNumber(value);
}

export function isNonNegativeNumber(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0;
}

export function parseDistinctBatchIds(raw: unknown): number[] {
  const values = Array.isArray(raw) ? raw : [];
  const ids: number[] = [];
  for (const item of values) {
    const parsed = Number(item);
    if (!Number.isFinite(parsed)) continue;
    const id = Math.trunc(parsed);
    if (id <= 0 || ids.includes(id)) continue;
    ids.push(id);
    if (ids.length >= 500) break;
  }
  return ids;
}
