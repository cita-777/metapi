import { useMemo, useState } from 'react';
import { BrandAvatar } from '@/components/shared/BrandAvatar';
import { LampBoard, LampPanel, LampStatus, type LampItem } from '@/components/shared/Lamps';
import {
  formatCompactNumber,
  formatCompactUsd,
  formatDurationMs,
  formatInteger,
  formatTimeLocal,
  formatUsd,
} from '../../../../domain/displayFormat';
import type { InsightLog, InsightLogsResponse } from '../../../../api';
import { failureOf, latencyLevel, logLamp } from './logPresentation';

/** 不到这个数量时，列表本身就能看完，不需要总览。 */
const MIN_LOGS = 12;

interface LogLamp extends LampItem {
  log: InsightLog;
}

/** 请求波形：一根灯柱是本页的一次调用，左旧右新，高度是耗时，颜色是结果。 */
export function LogPanel({
  logs,
  summary,
  onOpen,
}: {
  logs: readonly InsightLog[];
  summary: InsightLogsResponse['summary'];
  onOpen: (id: number) => void;
}) {
  const [active, setActive] = useState<LogLamp | null>(null);
  const lamps = useMemo(
    () =>
      [...logs].reverse().map((log) => ({
        id: String(log.id),
        name: log.modelRequested ?? '未知模型',
        state: logLamp(log),
        status: `${failureOf(log)?.short ?? '成功'}，${formatDurationMs(log.latencyMs)}`,
        level: latencyLevel(log.latencyMs),
        log,
      })),
    [logs],
  );
  if (logs.length < MIN_LOGS) return null;
  const facts = [
    summary.costSamples > 0 && { label: (summary.unknownCostCount ? '≥ ' : '') + formatCompactUsd(summary.knownCostUsd), title: `消费 ${formatUsd(summary.knownCostUsd, { exact: true })}` },
    summary.tokenSamples > 0 && { label: `${summary.unknownTokenCount ? '≥ ' : ''}${formatCompactNumber(summary.knownTokens)} Token`, title: `${formatInteger(summary.knownTokens)} Token` },
    summary.latencySamples > 0 && { label: `平均 ${formatDurationMs(summary.averageLatencyMs)}`, title: '平均耗时' },
  ].filter((fact) => fact !== false);
  return (
    <LampPanel
      label="调用总览"
      className="@2xl/panel:h-36"
      title={
        active ? (
          <>
            <BrandAvatar model={active.name} size={16} onInk />
            <span translate="no" className="truncate">{active.name}</span>
          </>
        ) : (
          '成功率'
        )
      }
      value={
        active
          ? formatDurationMs(active.log.latencyMs)
          : summary.totalCount > 0
            ? `${((summary.successCount / summary.totalCount) * 100).toFixed(1)}%`
            : '—'
      }
      note={
        <span className="grid grid-cols-1">
          {/* 换行后仍让总览占位，悬停时灯柱不会移出指针。 */}
          <span aria-hidden={!!active} className="col-start-1 row-start-1 flex flex-wrap gap-x-3.5 gap-y-1 tabular-nums aria-hidden:invisible">
            {facts.map((fact) => (
              <span key={fact.label} title={fact.title}>{fact.label}</span>
            ))}
          </span>
          {active && (
            <span className="col-start-1 row-start-1">
              <LampStatus state={active.state}>
                {failureOf(active.log)?.short ?? '成功'}
                <span className="ml-3 tabular-nums">{formatTimeLocal(active.log.createdAt)}</span>
              </LampStatus>
            </span>
          )}
        </span>
      }
    >
      <LampBoard
        wave
        label="本页每次调用的耗时和结果"
        items={lamps}
        onActive={setActive}
        onOpen={(lamp) => onOpen(lamp.log.id)}
        className="h-16 @2xl/panel:h-full"
      />
    </LampPanel>
  );
}
