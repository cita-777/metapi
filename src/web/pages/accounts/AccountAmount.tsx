import type { BalanceConversion } from '../../../shared/officialBalance.js';
import { BalanceConversionNote } from '../../components/BalanceConversionNote.js';
import { formatUsd } from '../../domain/displayFormat.js';
import { usesManagementKey } from '../../domain/modelKey.js';

type AmountAccount = {
  site?: { platform?: string };
  credentialMode?: string;
  capabilities?: { canRefreshBalance?: boolean };
  lastBalanceRefresh?: string | null;
  balance?: number | null;
  balanceUsed?: number | null;
  balanceConversion?: BalanceConversion;
  todayReward?: number;
  todaySpend?: number;
};

/** 窄屏和桌面共用。API Key 余额未返回累计消费，保留独立的本地当日花费。 */
export function AccountAmount({ account, spend = false }: { account: AmountAccount; spend?: boolean }) {
  const managed = usesManagementKey(account.site?.platform);
  const balanceOnly = !managed && account.credentialMode === 'apikey' && account.capabilities?.canRefreshBalance;
  const daily = (spend ? account.todaySpend : account.todayReward) || 0;
  const amount = spend ? account.balanceUsed : account.balance;
  const unavailable = ((managed || balanceOnly) && !account.lastBalanceRefresh) || (balanceOnly && spend);
  return (
    <div>
      <div style={spend ? undefined : { fontWeight: 600, color: 'var(--color-text-primary)' }}>
        {unavailable ? '—' : balanceOnly ? formatUsd(amount) : `$${(amount || 0).toFixed(2)}`}
      </div>
      {balanceOnly && !spend && account.balanceConversion && (
        <div className="help-text" style={{ whiteSpace: 'normal', overflowWrap: 'anywhere' }}>
          <BalanceConversionNote conversion={account.balanceConversion} />
        </div>
      )}
      {!managed && (!balanceOnly || (spend && daily > 0)) && (
        <div style={{
          fontSize: 11, fontWeight: 500,
          color: daily > 0 ? (spend ? 'var(--color-danger)' : 'var(--color-success)') : 'var(--color-text-muted)',
        }}>
          {spend ? '-' : '+'}{daily.toFixed(2)}
        </div>
      )}
    </div>
  );
}
