import type { ReactNode } from 'react';
import { useI18n } from '@/i18n';
import { Layers } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { numberFontSize } from '@/components/shared/BigNumber';
import { CopyButton } from '@/components/shared/CopyButton';
import { LampMeter } from '@/components/shared/Lamps';
import { PickSlot } from '@/components/shared/Ledger';
import { Money } from '@/components/shared/Money';
import { OpenMark } from '@/components/shared/OpenMark';
import { RowFailure, type Failure } from '@/components/shared/RowFailure';
import { RowMenu, type RowAction } from '@/components/shared/RowMenu';
import { TimeAgo } from '@/components/shared/TimeAgo';
import { cn } from '@/lib/utils';
import { formatDateTimeLocal, formatInteger, formatRelativeTime, formatUsd } from '../../../../domain/displayFormat';
import { keyProblem, shareOf } from './keyState';
import type { ManagementDownstreamKey } from './resourceQueries';

/** 相邻的卡片用不同底色，像一叠钥匙卡，不用接近告警的珊瑚红。停用的密钥是一张白卡。 */
const TONES = ['cb-sky', 'cb-lemon', 'cb-mint'] as const;

/** 重置和删除前要能核对全名，也要给确认按钮留出空间。 */
export const CONFIRM_KEY_NAME = 'inline-block max-h-[30dvh] max-w-full overflow-y-auto align-bottom wrap-anywhere';

/** 中间的星号换成四个圆点，两头的字符更好认。 */
export const maskedKey = ({ keyMasked }: Pick<ManagementDownstreamKey, 'keyMasked'>) => keyMasked.replace(/\*+/g, ' •••• ');

/** 一把下游密钥：密钥本身、已用额度和调用入口。 */
export function KeyCard({
  value,
  slot,
  control,
  menu,
  failure,
  readKey,
  onOpen,
  onUsage,
}: {
  value: ManagementDownstreamKey;
  slot: { picker: ReactNode; picking: boolean; picked: boolean; open?: boolean };
  control: ReactNode;
  menu: RowAction[];
  /** 刚才没做成的事，写在密钥的位置。 */
  failure?: Failure;
  /** 读取完整的密钥，用来复制。 */
  readKey: () => Promise<string>;
  onOpen: () => void;
  /** 浏览器不让写剪贴板时带上完整的密钥，显示出来手动复制。 */
  onUsage: (apiKey?: string) => void;
}) {
  const { language } = useI18n();
  const dim = !value.enabled;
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
      {slot.open && <OpenMark shape="tile" />}
      <div className="flex items-start gap-2">
        {slot.picking && <PickSlot picking picker={slot.picker} />}
        <div className="min-w-0 flex-1">
          <button
            type="button"
            data-line-main
            data-record="key"
            aria-current={slot.open || undefined}
            onClick={onOpen}
            className="block w-full"
          >
            <span data-dim={dim} translate="no" title={value.name} className="block truncate text-base leading-snug font-semibold">
              {value.name}
            </span>
            {!failure && (
              <span data-dim={dim} translate="no" className="cb-muted mt-0.5 block truncate font-mono text-xs tracking-wide">
                {maskedKey(value)}
              </span>
            )}
          </button>
          {failure && <RowFailure failure={failure} className="mt-0.5" />}
          {labels.length > 0 && (
            <p data-dim={dim} translate="no" title={labels.join(' ')} className="mt-1.5 truncate text-xs font-medium">
              {labels.map((label) => <span key={label} className="mr-1.5">{label} </span>)}
            </p>
          )}
        </div>
        <div className="-mt-0.5 -mr-1.5 flex items-center gap-1">
          {control}
          <span className="cb-reveal inline-flex">
            <RowMenu name={value.name} items={menu} />
          </span>
        </div>
      </div>
      <div className="mt-auto pt-8" />
      <p data-dim={dim} className="@container flex min-w-0 flex-wrap items-baseline gap-x-2 gap-y-1">
        <span
          className="max-w-full leading-none font-semibold tracking-[-0.03em]"
          style={{ fontSize: numberFontSize(formatUsd(value.usedCost), 1.625) }}
        >
          <Money value={value.usedCost} className="whitespace-normal wrap-anywhere" />
        </span>
        {value.maxCost !== null && (
          <span className="cb-muted text-sm wrap-anywhere tabular-nums">/ {formatUsd(value.maxCost)}</span>
        )}
        {problem && <span className="ml-auto shrink-0 text-xs font-semibold text-[var(--cb-down)]">{problem}</span>}
      </p>
      {used !== null && (
        <div data-dim={dim} className="mt-4">
          <LampMeter value={used} label={spent === null ? '请求次数使用率' : '额度使用率'} />
        </div>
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
          <CopyButton title="复制密钥" aria-label={`复制密钥 ${value.name}`} value={readKey} blocked={onUsage} />
          <Button size="xs" onClick={() => onUsage()}>
            调用方法
          </Button>
        </div>
      </div>
    </article>
  );
}
