import { isNonNegativeNumber, parseFiniteNumber } from './numbers.js';

/** 保留旧面板带单位的奖励文案，区分明确的零和没有可记账数值。 */
export function readCheckinRewardAmount(value: unknown): number | undefined {
  const numeric = parseFiniteNumber(value);
  if (numeric !== undefined) return numeric >= 0 ? numeric : undefined;
  if (typeof value !== 'string') return;
  const match = value.replace(/,/g, '').match(/[-+]?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/);
  const amount = parseFiniteNumber(match?.[0]);
  return isNonNegativeNumber(amount) ? amount : undefined;
}

export function readCheckinMessageReward(message: string) {
  // 只接受旧面板的明确奖励词和连接词，避免跨过其他文案读到日期或连续签到天数。
  const match = message.match(/(?:获得了?|奖励|\breward(?:ed|\s+is)?\b|\breceived\b)\s*(?:[:：=为]\s*)?(?:[$¥￥]\s*)?(\+?\d+(?:,\d{3})*(?:\.\d+)?(?:e[+-]?\d+)?)(?![\d/-]|[.,]\d|\s*(?:[年月日天]|days?\b))/i);
  return readCheckinRewardAmount(match?.[1]);
}

export function parseCheckinRewardAmount(value: unknown): number {
  return readCheckinRewardAmount(value) ?? 0;
}

/** Normalize a successful log without mixing reward units or counting unverified credit. */
export function readCheckinLogReward<Kind extends string>(log: {
  reward?: string | null;
  message?: string | null;
  presetId?: string | null;
  rewardKind?: Kind | null;
  verificationState?: string | null;
}) {
  const legacy = log.rewardKind == null && log.presetId == null;
  return {
    legacy,
    kind: legacy ? 'balance' as const : log.rewardKind,
    amount: log.verificationState === 'unverified' ? 0
      : readCheckinRewardAmount(log.reward) ?? (legacy ? readCheckinMessageReward(log.message ?? '') : undefined) ?? 0,
  };
}
