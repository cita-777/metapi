import { useMemo } from 'react';
import { Money } from '@/components/shared/Money';
import type { LampItem, LampState } from '@/components/shared/Lamps';
import { useI18n } from '@/i18n';
import { readCheckinLogReward } from '../../../../../shared/checkinReward.js';
import { resolveConnectionLabel, siteBeside } from '../../../../domain/connectionLabel';
import { parseServerUtcDateTime } from '../../../../domain/displayFormat';
import type { CheckinItem } from '../../../../domain/operationsContracts';
import type { ManagementAccount } from '../management/resourceQueries';

/** 余额之外的奖励单位各不相同，不能折算成金额。 */
const REWARD_UNITS: Record<string, string> = { points: '积分', welfare: '福利', expiring: '限时额度' };

/**
 * 一条签到记录是哪个连接的，和别的页面写同一个名称；连接已经移除时，写当时记下的用户名。
 * beside 是旁边的补充：连接起了自己的名字就写站点，还是以站点命名的就写用户名。
 */
export function useCheckinName(
  accounts: readonly ManagementAccount[] | undefined,
): (item: CheckinItem) => { name: string; beside: string } {
  const { t } = useI18n();
  return useMemo(() => {
    const byId = new Map(accounts?.map((account) => [account.id, account]));
    return (item) => {
      const account = item.accountId == null ? undefined : byId.get(item.accountId);
      const username = item.accountName?.trim() ?? '';
      const known = account && resolveConnectionLabel(account);
      const name = known
        ? known.translate ? t(known.label) : known.label
        : username || (item.accountId == null ? t('连接已移除') : `#${item.accountId}`);
      return { name, beside: siteBeside(name, item.siteName) || (username === name ? '' : username) };
    };
  }, [accounts, t]);
}

/** 灯色：亮=已签到，红=失败，暗=没有签到，例如站点不支持或需要人工验证。 */
export function checkinLamp(status: string): LampState {
  if (status === 'success') return 'on';
  return status === 'failed' ? 'error' : 'off';
}

/** 只有成功的记录才有奖励。失败原因里的状态码等数字不能当成金额。 */
function rewardOf(item: CheckinItem) {
  return item.status === 'success' ? readCheckinLogReward(item) : { kind: null, amount: 0 };
}

/** 到账的余额。奖励是积分等其他单位，或还没有核实时为 0。 */
export function balanceReward(item: CheckinItem): number {
  const { kind, amount } = rewardOf(item);
  return kind === 'balance' ? amount : 0;
}

export function CheckinReward({ item }: { item: CheckinItem }) {
  const { kind, amount } = rewardOf(item);
  if (amount <= 0) return item.reward ? <span translate="no" className="cb-faint font-normal">{item.reward}</span> : null;
  if (kind === 'balance') return <span className="whitespace-nowrap">+<Money value={amount} /></span>;
  return (
    <span className="whitespace-nowrap">
      <span translate="no">+{amount.toLocaleString()}</span>
      <span className="cb-faint ml-1 text-xs font-normal">{REWARD_UNITS[kind ?? ''] ?? ''}</span>
    </span>
  );
}

/** 打开了自动签到、并且现在能够签到的连接。 */
export function checksIn(account: ManagementAccount): boolean {
  return (
    account.checkinEnabled &&
    account.capabilities.canCheckin &&
    account.status === 'active' &&
    account.site.status !== 'disabled'
  );
}

/** 打卡表上的一格：一个连接在一天里的签到结果。 */
export interface Punch extends LampItem {
  account: ManagementAccount;
  /** 这一天的零点。 */
  day: number;
  /** 这天算数的那次签到，没有签到时为空。 */
  record?: CheckinItem;
  /** 这天最后一条记录的编号，没有时为 0。 */
  latest: number;
  /** 这天到账的余额。 */
  reward: number;
}

export const rewardSum = (cells: readonly Pick<Punch, 'reward'>[]): number =>
  cells.reduce((total, { reward }) => total + reward, 0);

/**
 * 打卡表：一行一个自动签到的连接，一格一天，最后一格是今天。
 * records 从新到旧；days 是每一天的零点，从旧到新。
 */
export function punchCard(
  accounts: readonly ManagementAccount[],
  records: readonly CheckinItem[],
  days: readonly number[],
  todayUnavailable = false,
): Punch[][] {
  const dayOf = (time: number) => {
    let index = days.length - 1;
    while (index >= 0 && time < days[index]!) index -= 1;
    return index;
  };
  const byCell = new Map<string, CheckinItem[]>();
  for (const record of records) {
    const time = parseServerUtcDateTime(record.createdAt)?.getTime();
    if (record.accountId == null || time === undefined) continue;
    const key = `${record.accountId}:${dayOf(time)}`;
    const cell = byCell.get(key);
    if (cell) cell.push(record);
    else byCell.set(key, [record]);
  }
  const rows = accounts.filter(checksIn).map((account) =>
    days.map((day, index) => {
      const found = byCell.get(`${account.id}:${index}`) ?? [];
      // 先签到成功、后来又重复执行时，仍然算已签到。
      const record = found.find((item) => item.status === 'success') ?? found[0];
      return { account, day, record, latest: found[0]?.id ?? 0, reward: found.reduce((sum, item) => sum + balanceReward(item), 0) };
    }),
  );
  let highest = 0;
  for (const cells of rows) {
    for (const { reward } of cells) highest = Math.max(highest, reward);
  }
  const peak = Math.sqrt(highest);
  return rows.map((cells) =>
    cells.map((cell, index) => {
      const { account, day, record, reward } = cell;
      const today = index === days.length - 1;
      const state = record ? checkinLamp(record.status) : today && todayUnavailable ? 'warn' : 'off';
      return {
        ...cell,
        id: `${account.id}:${day}`,
        name: account.displayName,
        state,
        status: record
          ? state === 'on' ? '已签到' : record.message || (state === 'error' ? '签到失败' : '已跳过')
          : state === 'warn' ? '无法读取签到状态' : today ? '还没有签到' : '没有签到',
        // 亮度是奖励的多少。奖励不是余额时看不出多少，用中间的亮度。
        level: peak > 0 && reward > 0 ? Math.sqrt(reward) / peak : 0.6,
      };
    }),
  );
}
