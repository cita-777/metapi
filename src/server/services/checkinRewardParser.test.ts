import { describe, expect, it } from 'vitest';
import { parseCheckinRewardAmount, resolveCheckinRewardAmount } from './checkinRewardParser.js';

describe('checkinRewardParser', () => {
  it('parses numeric reward values', () => {
    expect(parseCheckinRewardAmount(3.5)).toBe(3.5);
    expect(parseCheckinRewardAmount('12')).toBe(12);
  });

  it('parses reward strings with text wrappers', () => {
    expect(parseCheckinRewardAmount('奖励 +2.75')).toBe(2.75);
    expect(parseCheckinRewardAmount('checkin success, reward=5')).toBe(5);
  });

  it('returns zero for missing or non-positive values', () => {
    expect(parseCheckinRewardAmount('')).toBe(0);
    expect(parseCheckinRewardAmount(null)).toBe(0);
    const resolved = resolveCheckinRewardAmount({ reward: '0', message: '签到成功 连签3天', rewardDetails: JSON.stringify({ unit: 'credit', normalizedAmount: 0, aggregatable: false }) });
    expect(resolved).toEqual({ aggregatable: false, amount: 0 });
    const nonAggregatable = resolveCheckinRewardAmount({ reward: '9', message: 'reward=9', rewardDetails: JSON.stringify({ unit: 'CNY', normalizedAmount: 4, aggregatable: false }) });
    expect(nonAggregatable).toEqual({ aggregatable: false, amount: 0 });
    expect(parseCheckinRewardAmount('-1')).toBe(0);
  });
});
