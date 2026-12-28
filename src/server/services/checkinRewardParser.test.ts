import { describe, expect, it } from 'vitest';
import { parseCheckinRewardAmount, readCheckinLogReward, readCheckinMessageReward } from './checkinRewardParser.js';

describe('checkinRewardParser', () => {
  it('旧日志只从明确的奖励文案取数，日期和连续签到天数不计入金额', () => {
    expect(readCheckinLogReward({ message: 'Received 2026-12-25' }).amount).toBe(0);
    expect(readCheckinLogReward({ message: '获得 7 天连续签到徽章' }).amount).toBe(0);
    expect(readCheckinLogReward({ message: '连续签到 9 天，奖励 1.25 USD' }).amount).toBe(1.25);
    expect(readCheckinLogReward({ message: 'Day 8, reward: 0' }).amount).toBe(0);
  });

  it.each([
    ['签到成功，获得了 1.25 USD', 1.25],
    ['checkin success, reward is $1.25', 1.25],
    ['checkin success, reward is $0', 0],
    ['获得了 9 天连续签到徽章', undefined],
    ['Reward is 9 days', undefined],
    ['Reward is 2026-12-25', undefined],
    ['获得了 2026 年签到徽章', undefined],
    ['reward expected in 3 days, $1.25', undefined],
  ] as const)('只在明确奖励词和金额之间接受已知连接词（%s）', (message, expected) => {
    expect(readCheckinMessageReward(message)).toBe(expected);
  });

  it('明确的零奖励、预设记录和未核实的金额都不能从消息补记', () => {
    const message = '已连续签到 10 天，获得了 2.5 USD';
    expect(readCheckinLogReward({ reward: '0', message }).amount).toBe(0);
    expect(readCheckinLogReward({ presetId: 'sub2api-pro-redeem', message }).amount).toBe(0);
    expect(readCheckinLogReward({ reward: '2.5', message, verificationState: 'unverified' }).amount).toBe(0);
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
