import { asFiniteNumber } from '../../shared/numbers.js';
export { asFiniteNumber, parseFiniteNumber, isNonNegativeNumber, parseDistinctBatchIds } from '../../shared/numbers.js';

export function clampNumber(value: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, value));
}

export function parseFloatPrefix(value: unknown): number | undefined {
  return asFiniteNumber(typeof value === 'string' ? Number.parseFloat(value.trim()) : value);
}

export function parseIntegerPrefix(value: unknown): number | undefined {
  if (typeof value === 'number' && Number.isFinite(value)) return Math.trunc(value);
  if (typeof value !== 'string') return undefined;
  const parsed = Number.parseInt(value.trim(), 10);
  return Number.isFinite(parsed) ? parsed : undefined;
}

export function parsePositiveInteger(value: unknown): number | undefined {
  const parsed = typeof value === 'string' ? Number.parseInt(value.trim(), 10) : value;
  if (typeof parsed !== 'number' || !Number.isFinite(parsed)) return undefined;
  const integer = Math.trunc(parsed);
  return integer > 0 ? integer : undefined;
}

export function parseIntegerIdOrNull(value: unknown): number | null {
  if (typeof value === 'number' && Number.isInteger(value) && value > 0) return value;
  if (typeof value !== 'string') return null;
  const parsed = Number.parseInt(value.trim(), 10);
  return Number.isInteger(parsed) && parsed > 0 ? parsed : null;
}

export function coerceFiniteNumber(value: unknown, fallback = 0): number {
  return asFiniteNumber(typeof value === 'number' ? value : Number(value), fallback);
}

export function roundNonNegativeInteger(value: unknown): number {
  return Math.max(0, Math.round(coerceFiniteNumber(value)));
}

export function truncateNonNegativeInteger(value: unknown): number {
  return Math.max(0, Math.trunc(coerceFiniteNumber(value)));
}

export function truncatePositiveNumberOrNull(value: unknown): number | null {
  const numberValue = asFiniteNumber(value, null);
  if (numberValue === null || numberValue <= 0) return null;
  return Math.trunc(numberValue);
}

export function roundPercent(value: number, precision: 1 | 2): number {
  const scale = 10 ** precision;
  return Math.round(value * scale) / scale;
}

export function parseBatchIds(input: unknown): number[] {
  if (!Array.isArray(input)) return [];
  return input
    .map((item) => Number.parseInt(String(item), 10))
    .filter((id) => Number.isFinite(id) && id > 0);
}
