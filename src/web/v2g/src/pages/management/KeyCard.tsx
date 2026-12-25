import type { ReactNode } from 'react';
import { useI18n } from '@/i18n';
import { Copy, Layers } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { LampMeter } from '@/components/shared/Lamps';
import { PickSlot } from '@/components/shared/Ledger';
import { Money } from '@/components/shared/Money';
import { RowMenu, type RowAction } from '@/components/shared/RowMenu';
import { TimeAgo } from '@/components/shared/TimeAgo';
import { cn } from '@/lib/utils';
import { formatDateTimeLocal, formatInteger, formatRelativeTime, formatUsd, parseServerUtcDateTime } from '../../../../domain/displayFormat';
import type { ManagementDownstreamKey } from './resourceQueries';

/** 相邻的卡片用不同底色，像一叠钥匙卡，不用接近告警的珊瑚红。停用的密钥是一张白卡。 */
const TONES = ['cb-sky', 'cb-lemon', 'cb-mint'] as const;

const shareOf = (used: number, limit: number | null) =>
  limit === null ? null : limit === 0 ? 1 : used / limit;

/** 密钥现在不能用的原因；能用时为空。 */
export function keyProblem(key: ManagementDownstreamKey, now = Date.now()): string {
  const expiry = parseServerUtcDateTime(key.expiresAt);
  if (expiry && expiry.getTime() <= now) return '已过期';
  if ((shareOf(key.usedCost, key.maxCost) ?? 0) >= 1) return '额度已用完';
  if ((shareOf(key.usedRequests, key.maxRequests) ?? 0) >= 1) return '请求次数已用完';
  return '';
}

/** 一把下游密钥：密钥本身、已用额度和调用入口。 */
export function KeyCard({
  value,
  slot,
  control,
  menu,
  busy,
  onOpen,
  onCopy,
  onUsage,
}: {
  value: ManagementDownstreamKey;
  slot: { picker: ReactNode; picking: boolean; picked: boolean };
  control: ReactNode;
  menu: RowAction[];
  busy: boolean;
  onOpen: () => void;
  onCopy: () => void;
  onUsage: () => void;
}) {
  const { language } = useI18n();
  const dim = !value.enabled || undefined;
  const problem = keyProblem(value);
  const spent = shareOf(value.usedCost, value.maxCost);
  const called = shareOf(value.usedRequests, value.maxRequests);
  const used = spent === null ? called : Math.max(spent, called ?? 0);
  const labels = [...new Set([...(value.groupName ? [value.groupName] : []), ...value.tags])];
  const scope = value.supportedModels.length
    ? `${value.supportedModels.length} 条模型规则`
    : value.allowedRouteIds.length
      ? `${value.allowedRouteIds.length} 条路由`
      : '';
  return (
    <article
      data-selected={slot.picked || undefined}
      className={cn(
        'cb-card relative flex h-full min-h-56 flex-col p-5',
        value.enabled ? ['cb-tile cb-ground', TONES[value.id % TONES.length]] : 'cb-pane',
      )}
    >
      <div className="flex items-start gap-2">
        {slot.picking && <PickSlot picking picker={slot.picker} />}
        <button type="button" data-line-main onClick={onOpen} className="min-w-0 flex-1">
          <span data-dim={dim} translate="no" title={value.name} className="block truncate text-base leading-snug font-semibold">
            {value.name}
          </span>
          <span data-dim={dim} translate="no" className="cb-muted mt-0.5 block truncate font-mono text-xs tracking-wide">
            {value.keyMasked.replace(/\*+/g, ' •••• ')}
          </span>
          {labels.length > 0 && (
            <span data-dim={dim} translate="no" title={labels.join(' ')} className="mt-1.5 block truncate text-xs font-medium">
              {labels.map((label) => <span key={label} className="mr-1.5">{label} </span>)}
            </span>
          )}
        </button>
        <div className="-mt-0.5 -mr-1.5 flex items-center gap-1">
          {control}
          <span className="cb-reveal inline-flex">
            <RowMenu name={value.name} items={menu} />
          </span>
        </div>
      </div>
      <div className="mt-auto pt-8" />
      <p data-dim={dim} className="flex min-w-0 flex-wrap items-baseline gap-x-2 gap-y-1">
        <span className="truncate text-[1.625rem] leading-none font-semibold tracking-[-0.03em]">
          <Money value={value.usedCost} />
        </span>
        {value.maxCost !== null && (
          <span className="cb-muted shrink-0 text-sm tabular-nums">/ {formatUsd(value.maxCost)}</span>
        )}
        {problem && <span className="ml-auto shrink-0 text-xs font-semibold text-[var(--cb-down)]">{problem}</span>}
      </p>
      {used !== null && (
        <LampMeter
          value={used}
          label={spent === null ? '请求次数使用率' : '额度使用率'}
          className={cn('mt-4', dim && 'opacity-45')}
        />
      )}
      <div className="mt-4 flex min-h-8 items-center justify-between gap-3">
        <div data-dim={dim} className="cb-muted flex min-w-0 flex-wrap gap-x-3 gap-y-0.5 text-xs leading-relaxed tabular-nums">
          <span>
            {`${formatInteger(value.usedRequests)}${value.maxRequests !== null ? ` / ${formatInteger(value.maxRequests)}` : ''} 次请求`}
          </span>
          {value.lastUsedAt && <TimeAgo value={value.lastUsedAt} label="最近使用" />}
          {value.expiresAt && problem !== '已过期' && (
            <span title={`到期时间 ${formatDateTimeLocal(value.expiresAt)}`}>{`${formatRelativeTime(value.expiresAt, language)}到期`}</span>
          )}
          {scope && (
            <span className="inline-flex items-center gap-1">
              <Layers className="size-3.5" aria-hidden="true" />
              {scope}
            </span>
          )}
        </div>
        <div className="flex shrink-0 items-center gap-1">
          <Button size="icon-xs" variant="ghost" title="复制密钥" aria-label={`复制密钥 ${value.name}`} disabled={busy} onClick={onCopy}>
            <Copy />
          </Button>
          <Button size="xs" disabled={busy} onClick={onUsage}>
            调用方法
          </Button>
        </div>
      </div>
    </article>
  );
}
