import { describe, expect, it } from 'vitest';
import { readCheckinLogReward } from '../../../../../shared/checkinReward.js';
import { account } from '@/testing/records';
import type { CheckinItem } from '../../../../domain/operationsContracts';
import { balanceReward, checkinLamp, checksIn, punchCard } from './checkinPresentation';

function record(value: Partial<CheckinItem>): CheckinItem {
  const row: CheckinItem = {
    id: 1, accountId: 1, accountName: null, identityRevision: 1, siteId: 1, siteName: null, status: 'success',
    message: null, reward: null, rewardKind: null, verificationState: null, createdAt: null, presetId: null,
    canRetry: true, outcomeLabel: '签到成功', presetLabel: null, balanceReward: 0, ...value,
  };
  const reward = readCheckinLogReward(row);
  return { ...row, balanceReward: value.balanceReward ?? (row.status === 'success' && reward.kind === 'balance' ? reward.amount : 0) };
}
const member = (id: number, change = {}) =>
  account({
    id,
    displayName: `账号 ${id}`,
    checkinEnabled: true,
    capabilities: { canCheckin: true, canRefreshBalance: true, proxyOnly: false },
    ...change,
  });

describe('签到结果', () => {
  it('成功亮、失败红、其他为暗', () => {
    expect(['success', 'failed', 'skipped', 'unknown'].map(checkinLamp)).toEqual(['on', 'error', 'off', 'off']);
  });

  it('失败记录里的数字、积分和没有核实的奖励都不算余额', () => {
    const reward = { reward: '1.5', rewardKind: 'balance', verificationState: 'verified' } as const;
    expect(balanceReward(record(reward))).toBe(1.5);
    expect(balanceReward(record({ ...reward, balanceReward: 0.25 }))).toBe(0.25);
    expect(balanceReward(record({ ...reward, status: 'failed' }))).toBe(0);
    expect(balanceReward(record({ ...reward, rewardKind: 'points' }))).toBe(0);
    expect(balanceReward(record({ ...reward, verificationState: 'unverified' }))).toBe(0);
  });

  it('旧日志从中英文消息读到账金额，保留明确的零和未核实状态', () => {
    const message = '签到成功，获得了 1.25 USD';
    expect(balanceReward(record({ message }))).toBe(1.25);
    expect(balanceReward(record({ message: 'checkin success, reward is $1.25' }))).toBe(1.25);
    expect(balanceReward(record({ message, reward: '0' }))).toBe(0);
    expect(balanceReward(record({ message, verificationState: 'unverified' }))).toBe(0);
  });

  it('只有开启签到、能签到并且没有停用的连接才参加', () => {
    const base = member(1);
    expect(checksIn(base)).toBe(true);
    expect(checksIn(member(1, { checkinEnabled: false }))).toBe(false);
    expect(checksIn(member(1, { status: 'disabled' }))).toBe(false);
    expect(checksIn(member(1, { site: { ...base.site, status: 'disabled' } }))).toBe(false);
    expect(checksIn(member(1, { capabilities: { ...base.capabilities, canCheckin: false } }))).toBe(false);
  });

  it('打卡表按连接排列，重复执行仍算已签到，保留最后一次记录的编号', () => {
    const createdAt = '2026-12-10T10:00:00Z';
    const days = [Date.parse('2026-12-10T00:00:00Z')];
    const lamps = punchCard(
      [member(1), member(2), member(3)],
      [
        record({ createdAt, id: 9, accountId: 3, status: 'skipped', message: '今天已经签到' }),
        record({ createdAt, id: 8, accountId: 3 }),
        record({ createdAt, id: 7, accountId: 2, status: 'failed', message: '需要登录' }),
      ],
      days,
    ).flat();
    expect(lamps[2]).toMatchObject({ latest: 9, record: { id: 8 } });
    expect(lamps.map((lamp) => [lamp.name, lamp.state, lamp.status])).toEqual([
      ['账号 1', 'off', '还没有签到'],
      ['账号 2', 'error', '需要登录'],
      ['账号 3', 'on', '已签到'],
    ]);
  });
});
