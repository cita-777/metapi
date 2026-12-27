import { formatMessage, useI18n } from '@/i18n';
import type { ReactNode } from 'react';
import { Route } from 'lucide-react';
import { ProviderLabel } from '@/components/shared/EnumLabel';
import { ErrorText } from '@/components/shared/ErrorText';
import { PickSlot } from '@/components/shared/Ledger';
import { Ring } from '@/components/shared/Ring';
import { RowMenu, type RowAction } from '@/components/shared/RowMenu';
import { cn } from '@/lib/utils';
import { formatDateTimeMinuteLocal } from '../../../../domain/displayFormat';
import type { OAuthConnectionInfo } from '../../../../api';
import { connectionLamp, connectionProblem } from './connectionState';
import { ProviderAvatar } from './ProviderAvatar';
import type { ManagementAccount } from './resourceQueries';

type QuotaWindow = NonNullable<OAuthConnectionInfo['quota']>['windows']['fiveHour'];

function QuotaRing({ label, window }: { label: string; window: QuotaWindow }) {
  if (!window.supported || typeof window.remaining !== 'number') return null;
  const remaining = Math.round(window.remaining);
  return (
    <div className="flex items-center gap-3">
      <Ring value={remaining} size={64} label={`${label}额度剩余 ${remaining}%`}>
        <span className="text-[0.9375rem]">{remaining}</span>
        <span className="text-xs font-normal">%</span>
      </Ring>
      <div className="min-w-0 text-xs leading-relaxed">
        <p className="font-semibold">{label}</p>
        {window.resetAt && (
          <p className="cb-faint">{`${formatDateTimeMinuteLocal(window.resetAt).slice(5)} 重置`}</p>
        )}
      </div>
    </div>
  );
}

/** 一个订阅账号：提供商、剩余额度和它能用的模型。 */
export function OAuthCard({
  account,
  connection,
  slot,
  control,
  action,
  footer,
  menu,
  onOpen,
  onOpenUnit,
}: {
  account: ManagementAccount;
  connection?: OAuthConnectionInfo;
  slot: { picker: ReactNode; picking: boolean; picked: boolean };
  control: ReactNode;
  /** 出问题时的处理按钮。 */
  action?: ReactNode;
  footer: ReactNode;
  menu: RowAction[];
  onOpen: () => void;
  /** 打开它所属的路由单元。 */
  onOpenUnit: () => void;
}) {
  const problem = connectionProblem(account) || (account.status === 'active' && connection?.lastModelSyncError) || '';
  const { t } = useI18n();
  const quota = connection?.quota;
  const plan = quota?.subscription?.planType ?? connection?.planType;
  const dim = account.status === 'disabled' || undefined;
  const unit = connection?.routeUnit;
  // 平时不写在卡片上的信息，指到名称时能看到。
  const details = [
    account.displayName,
    connection?.email !== account.displayName && connection?.email,
    connection?.projectId && formatMessage('项目 {0}', { 0: connection.projectId }, t),
    account.note,
    connection?.useSystemProxy ? t('使用系统代理') : account.hasProxy && t('使用单独的代理'),
  ]
    .filter(Boolean)
    .join('\n');
  const rings = quota && (typeof quota.windows.fiveHour.remaining === 'number'
    || typeof quota.windows.sevenDay.remaining === 'number');
  const quotaError = quota?.lastError || (quota?.status === 'error' && (quota.providerMessage || '额度查询失败'));
  return (
    <article
      data-selected={slot.picked || undefined}
      className="cb-pane cb-card flex h-full flex-col gap-5 p-5"
    >
      <div className="flex items-start gap-3">
        <PickSlot picker={slot.picker} picking={slot.picking} dim={dim}>
          <ProviderAvatar provider={account.oauthProvider} />
        </PickSlot>
        <button
          type="button"
          data-line-main
          onClick={onOpen}
          className="min-w-0 flex-1"
        >
          <span data-dim={dim} translate="no" title={details} className="block truncate text-[0.9375rem] leading-snug font-semibold">
            {account.displayName}
          </span>
          <span data-dim={dim} className="cb-faint mt-0.5 block truncate text-xs">
            <ProviderLabel value={account.oauthProvider} />
            {plan && <span translate="no" className="capitalize"> {plan}</span>}
          </span>
        </button>
        <div className="flex items-center gap-1">
          {control}
          <span className="cb-reveal inline-flex">
            <RowMenu name={account.displayName} items={menu} />
          </span>
        </div>
      </div>
      {rings && (
        <div data-dim={dim} className="grid grid-cols-2 gap-3">
          <QuotaRing label="5 小时" window={quota.windows.fiveHour} />
          <QuotaRing label="7 天" window={quota.windows.sevenDay} />
        </div>
      )}
      {(problem || quotaError) && (
        <div className="flex items-center justify-between gap-3">
          <p className={cn('min-w-0 text-xs leading-relaxed break-words', connectionLamp(account) === 'error' ? 'text-[var(--cb-down)]' : 'text-[var(--cb-warn)]')}>
            {problem && <ErrorText error={problem} expandable />}
            {problem && quotaError && <br />}
            {quotaError && <ErrorText error={quotaError} expandable />}
            {quotaError && rings && quota.lastSyncAt && (
              <span className="block">{formatMessage('上次读取于 {0}', { 0: formatDateTimeMinuteLocal(quota.lastSyncAt) }, t)}</span>
            )}
          </p>
          {action}
        </div>
      )}
      <div className="cb-muted mt-auto flex flex-wrap items-center gap-x-4 gap-y-1 text-xs">
        {footer}
        {unit && (
          <button
            type="button"
            title={`路由单元 ${unit.name}，共 ${unit.memberCount} 个账号`}
            onClick={onOpenUnit}
            className="cb-faint inline-flex min-w-0 cursor-pointer items-center gap-1.5 rounded-full outline-none hover:text-[var(--cb-text)] focus-visible:ring-2 focus-visible:ring-ring"
          >
            <Route className="size-3.5 shrink-0" aria-hidden="true" />
            <span translate="no" className="truncate">{unit.name}</span>
          </button>
        )}
      </div>
    </article>
  );
}
