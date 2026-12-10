import { coerceFiniteNumber } from '../shared/numbers.js';

export function roundCost(value: number): number {
  return Math.round(Math.max(0, value) * 1_000_000) / 1_000_000;
}

export function normalizeRatio(value: unknown, fallback: number): number {
  const ratio = coerceFiniteNumber(value, Number.NaN);
  if (Number.isFinite(ratio) && ratio >= 0) return ratio;
  return fallback;
}
