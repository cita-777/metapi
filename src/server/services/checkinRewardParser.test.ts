import { describe, expect, it } from 'vitest';
import { parseCheckinRewardAmount, readCheckinLogReward } from './checkinRewardParser.js';

describe('checkinRewardParser', () => {
  it('日志已有明确的零奖励时不从成功消息提取其他数字', () => {
    expect(readCheckinLogReward({ reward: '0', message: '已连续签到 10 天' }).amount).toBe(0);
  });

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
    expect(parseCheckinRewardAmount('checked in')).toBe(0);
    expect(parseCheckinRewardAmount('-1')).toBe(0);
  });
});
