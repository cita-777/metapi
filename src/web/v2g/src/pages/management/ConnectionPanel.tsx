import { useState } from 'react';
import { useErrorText } from '@/components/shared/ErrorText';
import { LampBoard, LampPanel, LampStatus, type LampItem } from '@/components/shared/Lamps';
import { Money } from '@/components/shared/Money';
import { useI18n } from '@/i18n';
import { cn } from '@/lib/utils';
import { formatUsd } from '../../../../domain/displayFormat';
import { connectionLamp, connectionProblem, connectionStatus, isUsable } from './connectionState';
import type { ManagementAccount } from './resourceQueries';

/** 不到这个数量时，列表本身就能看完，不需要总览。 */
const MIN_CONNECTIONS = 4;

interface ConnectionLamp extends LampItem {
  account: ManagementAccount;
}

/** 余额相差几个数量级，用对数高度才能同时看清大户和小户。都没有余额信息时高度没有意义，画成一样高。 */
function lampsOf(
  accounts: readonly ManagementAccount[],
  formatProblem: (value: unknown) => string,
  t: (text: string) => string,
): ConnectionLamp[] {
  const peak = Math.log10(Math.max(0, ...accounts.map((account) => account.balance ?? 0)) + 1);
  return [...accounts]
    .sort((left, right) => (right.balance ?? -Infinity) - (left.balance ?? -Infinity))
    .map((account) => {
      const problem = connectionProblem(account);
      return {
        id: String(account.id),
        name: account.displayName,
        state: connectionLamp(account),
        status: problem ? formatProblem(problem) : t(connectionStatus(account)),
        level: peak > 0 ? Math.log10(Math.max(0, account.balance ?? 0) + 1) / peak : 0.7,
        account,
      };
    });
}

/** 九位整数加上负号就可能超出读数列。 */
function needsCompactBalance(value: number | null) {
  return value !== null && Math.abs(value) >= 100_000_000;
}

/** 触屏上也直接写出完整值，读屏只读一遍。 */
function BalanceReading({ value }: { value: number }) {
  const compact = needsCompactBalance(value);
  return (
    <span translate="no" className="block wrap-anywhere whitespace-normal">
      <span aria-hidden={compact}>
        <Money value={value} compact={compact} className="whitespace-normal" />
      </span>
      {compact && (
        <span className="cb-muted mt-1 block text-sm font-medium tracking-normal">
          {formatUsd(value, { exact: true })}
        </span>
      )}
    </span>
  );
}

/** 连接总览：一根灯柱是一个连接，高度是余额，颜色是状态。指到哪根，左侧就读出哪个。 */
export function ConnectionPanel({
  accounts,
  onOpen,
}: {
  accounts: readonly ManagementAccount[];
  onOpen: (account: ManagementAccount) => void;
}) {
  const { t } = useI18n();
  const errorText = useErrorText();
  const [activeId, setActiveId] = useState<string | null>(null);
  if (accounts.length < MIN_CONNECTIONS) return null;
  const lamps = lampsOf(accounts, errorText, t);
  const active = lamps.find(({ id }) => id === activeId);
  const known = accounts.filter((account) => account.balance !== null);
  const usable = accounts.filter(isUsable).length;
  const total = known.length > 0 ? known.reduce((sum, account) => sum + (account.balance ?? 0), 0) : null;
  const balance = active ? active.account.balance : total;
  // 上下排布时，切换读数不能把灯柱从指针下移走。总额和单项都可能需要第二行。
  const reserveExact = needsCompactBalance(total) || known.some((account) => needsCompactBalance(account.balance));
  return (
    <LampPanel
      label="连接总览"
      className="@2xl/panel:min-h-44"
      title={
        <span translate={active ? 'no' : undefined} className="truncate">
          {active ? active.name : known.length > 0 ? '总余额' : '可用连接'}
        </span>
      }
      value={
        <span
          className={cn(
            'block min-h-[1em]',
            known.length > 0 && '@max-xs/panel:text-[1.75rem]',
            reserveExact && '@max-2xl/panel:min-h-[calc(1em+1.5rem)]',
          )}
        >
          {balance !== null ? (
            <BalanceReading value={balance} />
          ) : active ? (
            <span className="cb-faint block text-xl">没有余额信息</span>
          ) : (
            <>
              {usable}
              <span className="cb-faint font-normal"> / {accounts.length}</span>
            </>
          )}
        </span>
      }
      note={
        active ? (
          <LampStatus state={active.state}>
            <span translate="no">{active.status}</span>
          </LampStatus>
        ) : (
          known.length > 0 && `${usable} / ${accounts.length} 个连接可用`
        )
      }
    >
      <LampBoard
        label="每个连接的余额和状态"
        items={lamps}
        onActive={(lamp) => setActiveId(lamp?.id ?? null)}
        onOpen={(lamp) => onOpen(lamp.account)}
        className="h-24 @2xl/panel:h-full"
      />
    </LampPanel>
  );
}
