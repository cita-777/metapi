import { Money } from '@/components/shared/Money';
import type { LampItem, LampState } from '@/components/shared/Lamps';
import { useI18n } from '@/i18n';
import { readCheckinLogReward } from '../../../../../shared/checkinReward.js';
import type { CheckinItem } from '../../../../domain/operationsContracts';
import type { ManagementAccount } from '../management/resourceQueries';

/** 余额之外的奖励单位各不相同，不能折算成金额。 */
const REWARD_UNITS: Record<string, string> = { points: '积分', welfare: '福利', expiring: '限时额度' };

export function useCheckinName(item: CheckinItem): string {
  const { t } = useI18n();
  if (item.accountName?.trim()) return item.accountName;
  return item.accountId == null ? t('连接已移除') : `#${item.accountId}`;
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

export interface CheckinLamp extends LampItem {
  /** 今天最近一次签到，还没有签到时为空。 */
  record?: CheckinItem;
  reward: number;
}

/** 每个连接今天的签到结果。records 从新到旧。 */
export function todayLamps(accounts: readonly ManagementAccount[], records: readonly CheckinItem[]): CheckinLamp[] {
  const byAccount = new Map<number, CheckinItem[]>();
  for (const record of records) {
    if (record.accountId == null) continue;
    const list = byAccount.get(record.accountId);
    if (list) list.push(record);
    else byAccount.set(record.accountId, [record]);
  }
  const rows = accounts.filter(checksIn).map((account) => {
    const today = byAccount.get(account.id) ?? [];
    // 先签到成功、后来又重复执行时，仍然算已签到。
    const record = today.find((item) => item.status === 'success') ?? today[0];
    return { account, record, reward: today.reduce((sum, item) => sum + balanceReward(item), 0) };
  });
  const peak = Math.sqrt(Math.max(0, ...rows.map((row) => row.reward)));
  const order: Record<LampState, number> = { on: 0, warn: 1, error: 2, off: 3 };
  return rows
    .map(({ account, record, reward }) => {
      const state = record ? checkinLamp(record.status) : 'off';
      return {
        id: String(account.id),
        name: account.displayName,
        state,
        status: !record ? '还没有签到' : state === 'on' ? '已签到' : record.message || (state === 'error' ? '签到失败' : '已跳过'),
        level: state === 'on' ? (peak > 0 ? 0.15 + (Math.sqrt(reward) / peak) * 0.85 : 0.7) : state === 'error' ? 0.4 : 0.05,
        record,
        reward,
      };
    })
    .sort((left, right) => order[left.state] - order[right.state] || right.reward - left.reward);
}
