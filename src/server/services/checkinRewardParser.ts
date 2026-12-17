function toFiniteNumber(value: unknown): number | null {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!trimmed) return null;
  const parsed = Number(trimmed);
  if (Number.isFinite(parsed)) return parsed;
  return null;
}

export function parseCheckinRewardAmount(value: unknown): number {
  const numeric = toFiniteNumber(value);
  if (numeric != null) {
    return numeric > 0 ? numeric : 0;
  }

  if (typeof value !== 'string') return 0;
  const text = value.trim();
  if (!text) return 0;

  const normalized = text.replace(/,/g, '');
  const match = normalized.match(/[-+]?\d+(?:\.\d+)?/);
  if (!match) return 0;

  const parsed = Number(match[0]);
  if (!Number.isFinite(parsed) || parsed <= 0) return 0;
  return parsed;
}

export type CheckinRewardDetails = { aggregatable: boolean; normalizedAmount: number };
export function parseCheckinRewardDetails(value: unknown): CheckinRewardDetails | null {
  if (typeof value !== 'string' || !value.trim()) return null;
  try {
    const parsed: unknown = JSON.parse(value);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
    const record = parsed as Record<string, unknown>;
    if (typeof record.unit !== 'string') return null;
    const amount = Number(record.normalizedAmount);
    return { aggregatable: record.aggregatable === true, normalizedAmount: Number.isFinite(amount) && amount >= 0 ? amount : 0 };
  } catch { return null; }
}

export function resolveCheckinRewardAmount(input: { reward?: unknown; message?: unknown; rewardDetails?: unknown }): { aggregatable: boolean; amount: number } {
  const details = parseCheckinRewardDetails(input.rewardDetails);
  if (details) return { aggregatable: details.aggregatable, amount: details.aggregatable ? details.normalizedAmount : 0 };
  return { aggregatable: true, amount: parseCheckinRewardAmount(input.reward) || parseCheckinRewardAmount(input.message) };
}
