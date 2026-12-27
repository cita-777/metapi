import { protocolMarkers } from '../../../../domain/proxyProtocolPresentation';
import { ArrowDown, ArrowUp } from 'lucide-react';
import { BrandAvatar } from '@/components/shared/BrandAvatar';
import { Money } from '@/components/shared/Money';
import { RowTime } from '@/components/shared/RowTime';
import { cn } from '@/lib/utils';
import type { InsightLog } from '../../../../api';
import { resolveLogConnectionLabel, siteBeside } from '../../../../domain/connectionLabel';
import {
  formatCompactNumber,
  formatInteger,
} from '../../../../domain/displayFormat';
import { failureOf, logLamp } from './logPresentation';
import { SpeedLine } from './SpeedLine';
import type { TimeScale } from './timeScale';

const TONE = { on: '', warn: 'font-medium text-[var(--cb-warn)]', error: 'font-medium text-[var(--cb-down)]', off: 'cb-faint' };

/** 一次调用。宽的时候一行写完；窄的时候连接和密钥移到模型名下面，手机上时间也移下来。 */
export function LogRow({
  log,
  next,
  joined,
  accounts,
  keyLabel,
  scale,
  open,
  onOpen,
}: {
  log: InsightLog;
  /** 失败后接手的那一次。 */
  next?: InsightLog;
  /** 接手的就在上面一行。 */
  joined?: boolean;
  accounts: Parameters<typeof resolveLogConnectionLabel>[1];
  keyLabel?: { label: string; translate: boolean };
  scale: TimeScale;
  open: boolean;
  onOpen: () => void;
}) {
  const connection = resolveLogConnectionLabel(log, accounts);
  const site = siteBeside(connection.label, log.siteName);
  const failure = failureOf(log);
  const state = logLamp(log);
  const model = log.modelRequested;
  const markers = protocolMarkers(log.protocol);
  // 没有成功的调用一般不计费，不显示 $0.00。
  const cost = log.estimatedCost !== null && (log.estimatedCost > 0 || !failure) && <Money value={log.estimatedCost} compact />;
  const reason = failure && (
    <span className="truncate">
      <span title={failure.short} className={TONE[state]}>{failure.short}</span>
      {next && <span className="cb-muted">{`，已换 ${resolveLogConnectionLabel(next, accounts).label}`}</span>}
    </span>
  );
  const line = (
    <span
      translate={connection.translate ? undefined : 'no'}
      title={`${connection.label} ${site}`.trim()}
      className="truncate"
    >
      <span className="cb-muted">{connection.label}</span>
      {site && <span className="cb-faint ml-1">{' '}{site}</span>}
    </span>
  );
  const key = keyLabel && (
    <span translate={keyLabel.translate ? undefined : 'no'} title={keyLabel.label} className="cb-faint truncate">
      {keyLabel.label}
    </span>
  );
  return (
    <button
      type="button"
      data-line-main
      data-record="日志"
      aria-current={open || undefined}
      onClick={onOpen}
      className="cb-log"
    >
      <RowTime value={log.createdAt} className="[grid-area:time] @max-xl/paper:hidden" />
      <span data-joined={joined || undefined} className="cb-log-icon [grid-area:icon]">
        <BrandAvatar model={model ?? 'unknown'} size={22} />
      </span>
      <span className="cb-log-name flex min-w-0 items-baseline gap-2 [grid-area:name] @max-3xl/paper:contents">
        <span
          translate={model ? 'no' : undefined}
          title={model ?? undefined}
          className="truncate text-sm font-semibold @max-3xl/paper:self-end @max-3xl/paper:[grid-area:name]"
        >
          {model ?? '未知模型'}
        </span>
        <span className="cb-log-note [grid-area:note] @3xl/paper:contents">
          <RowTime value={log.createdAt} always className="@xl/paper:hidden" />
          <span className="flex @3xl/paper:hidden">{line}</span>
          {reason && <span className="flex @3xl/paper:hidden">{reason}</span>}
          {markers.map((marker) => (
            <span key={marker} className="cb-faint shrink-0 whitespace-nowrap @3xl/paper:text-xs">{marker}</span>
          ))}
          {!reason && key && <span className="flex @3xl/paper:hidden">{key}</span>}
        </span>
      </span>
      <span className="cb-log-note [grid-area:note] @max-3xl/paper:hidden @5xl/paper:hidden">
        {line}
        {key && <span className="flex">{key}</span>}
      </span>
      <span className="flex min-w-0 [grid-area:line] @max-5xl/paper:hidden">{line}</span>
      <span className="flex min-w-0 [grid-area:key] @max-5xl/paper:hidden">{key}</span>
      <SpeedLine log={log} state={state} scale={scale} className="[grid-area:speed]" />
      {failure ? (
        <span className="flex min-w-0 items-center justify-end gap-3 [grid-column:tokens-start/cost-end] [grid-row:1/-1] @max-3xl/paper:hidden">
          {reason}
        </span>
      ) : (
        <span
          title={`输入 ${formatInteger(log.promptTokens)}，输出 ${formatInteger(log.completionTokens)} Token`}
          className="cb-faint flex justify-end gap-3 tabular-nums [grid-area:tokens] @max-3xl/paper:hidden"
        >
          <span className="inline-flex items-center gap-0.5">
            <ArrowUp className="size-3 opacity-60" aria-hidden="true" />
            {formatCompactNumber(log.promptTokens)}
          </span>
          <span className="inline-flex min-w-12 items-center justify-end gap-0.5">
            <ArrowDown className="size-3 opacity-60" aria-hidden="true" />
            {formatCompactNumber(log.completionTokens)}
          </span>
        </span>
      )}
      <span className={cn('cb-log-cost text-right text-sm font-semibold tabular-nums [grid-area:cost]', failure && '@3xl/paper:hidden')}>
        {cost}
      </span>
    </button>
  );
}
