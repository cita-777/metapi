export function toFiniteNumber(value: unknown, fallback?: number): number;
export function toFiniteNumber(value: unknown, fallback: null): number | null;
export function toFiniteNumber(value: unknown, fallback: number | null = 0): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : fallback;
}

export function toPositiveInteger(value: unknown): number | null {
  const integer = Math.trunc(toFiniteNumber(value));
  return integer > 0 ? integer : null;
}

export function parseNumberInput(value: string, fallback: number): number {
  return toFiniteNumber(Number(value), fallback);
}

function trimTrailingZero(value: string): string {
  return value.replace(/\.0$/, '');
}

export function formatCompactTokenMetric(value: number): string {
  const normalized = Math.round(toFiniteNumber(value));
  const absoluteValue = Math.abs(normalized);

  if (absoluteValue >= 1_000_000_000) {
    return `${trimTrailingZero((normalized / 1_000_000_000).toFixed(1))}B`;
  }

  if (absoluteValue >= 1_000_000) {
    return `${trimTrailingZero((normalized / 1_000_000).toFixed(1))}M`;
  }

  if (absoluteValue >= 1_000) {
    return `${trimTrailingZero((normalized / 1_000).toFixed(1))}K`;
  }

  return normalized.toLocaleString();
}
