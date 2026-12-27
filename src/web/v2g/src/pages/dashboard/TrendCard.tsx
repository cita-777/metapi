import { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { LampBoard } from '@/components/shared/Lamps';
import { CorbelSegmented } from '@/components/ui/corbel-dashboard';
import { formatCompactNumber, formatInteger, formatUsd } from '../../../../domain/displayFormat';
import { logsPath } from '../proxy-logs/useLogFilters';
import { ChartCard } from './ChartCard';
import { spendDecimals, type DashboardChannelScope, type DashboardProjection } from './dashboardPresentation';
import { clockTicks, TREND_METRICS, trendHours, type TrendHour, type TrendMetric } from './trend';

const TRENDS: Record<TrendMetric, { short: string; chart: string; missing: string; exact: (value: number) => string }> = {
  spend: {
    short: '消耗', chart: '近 24 小时每小时消耗', missing: '近 24 小时的调用没有费用记录',
    exact: (value) => formatUsd(value, { exact: true }),
  },
  calls: { short: '调用', chart: '近 24 小时每小时调用次数', missing: '近 24 小时的调用没有次数记录', exact: formatInteger },
  tokens: { short: 'Token', chart: '近 24 小时每小时 Token 用量', missing: '近 24 小时的调用没有 Token 记录', exact: formatInteger },
};

/** 近 24 小时，一根灯柱是一个小时。只有读数正在说的那一根是亮的，点开是那一小时的日志。 */
export function TrendCard({ corbel, scope, className }: {
  corbel: DashboardProjection['corbel'];
  scope: DashboardChannelScope;
  className?: string;
}) {
  const navigate = useNavigate();
  const [metric, setMetric] = useState<TrendMetric>('spend');
  const [active, setActive] = useState<string | null>(null);
  const { hourlyBuckets } = corbel;
  const format = useMemo(() => {
    if (metric !== 'spend') return formatCompactNumber;
    const decimals = spendDecimals(hourlyBuckets.map(({ spend }) => spend));
    return (value: number) => formatUsd(value, { compact: true, decimals });
  }, [hourlyBuckets, metric]);
  const hours = useMemo(() => trendHours(hourlyBuckets, metric, format), [hourlyBuckets, metric, format]);
  const last = hours[hours.length - 1];
  const shown = hours.find(({ id }) => id === active) ?? last;
  const peak = hours.reduce<TrendHour | undefined>(
    (most, hour) => Number.isFinite(hour.value) && (!most || hour.value > most.value) ? hour : most,
    undefined,
  );
  // 有调用的时段都没有数据时写明原因，不画一排暗灯。
  const drawn = hours.some(({ calls, value }) => calls > 0 && Number.isFinite(value));
  return (
    <ChartCard
      index={2}
      title="24h 趋势"
      className={className}
      controls={(
        <CorbelSegmented
          small
          label="趋势指标"
          items={TREND_METRICS.map((id) => ({ id, label: TRENDS[id].short }))}
          value={metric}
          onChange={setMetric}
        />
      )}
    >
      <div className="mt-1 flex items-start justify-between gap-4 text-xs tabular-nums">
        {drawn && shown && (
          <div className="min-w-0">
            <p className="cb-muted">{shown === last ? '最近 1 小时' : <span translate="no">{shown.name}</span>}</p>
            <p className="mt-1.5 flex flex-wrap items-baseline gap-x-3 gap-y-1.5">
              <span
                title={Number.isFinite(shown.value) ? TRENDS[metric].exact(shown.value) : undefined}
                className="text-[1.75rem] leading-none font-semibold tracking-[-0.035em]"
              >
                {Number.isFinite(shown.value) ? format(shown.value) : '–'}
              </span>
              <span className="cb-faint flex gap-3">
                {!Number.isFinite(shown.value) && <span>统计不完整</span>}
                {metric !== 'calls' && Number.isFinite(shown.calls) && <span>{`${formatInteger(shown.calls)} 次调用`}</span>}
                {shown.failed > 0 && <span>{`${formatInteger(shown.failed)} 次失败`}</span>}
              </span>
            </p>
          </div>
        )}
        {Number.isFinite(corbel.rpm) && (
          <p title="最近一分钟的调用次数和 Token" className="cb-faint ml-auto flex shrink-0 gap-2.5">
            <span>RPM {formatCompactNumber(corbel.rpm)}</span>
            {Number.isFinite(corbel.tpm) && <span>TPM {formatCompactNumber(corbel.tpm)}</span>}
          </p>
        )}
      </div>
      {drawn && last && peak ? (
        <>
          {/* 顶上这条线是最高的那一小时，别的都和它比。 */}
          <p className="cb-faint mt-6 border-b border-[var(--cb-line)] pb-1 text-xs tabular-nums">{`最高 ${format(peak.value)}`}</p>
          <LampBoard
            label={TRENDS[metric].chart}
            items={hours}
            lit={last.id}
            onActive={(hour) => setActive(hour?.id ?? null)}
            onOpen={(hour) => void navigate(logsPath({ range: hour, access: scope }))}
            className="min-h-36 flex-1 [&>button]:max-w-none"
          />
          <p aria-hidden="true" className="cb-faint relative mt-2.5 h-4 text-xs tabular-nums">
            {clockTicks(hours[0]!.start, last.end).map(({ at, label }) => (
              <span key={label} className="absolute -translate-x-1/2" style={{ left: `${at * 100}%` }}>{label}</span>
            ))}
          </p>
        </>
      ) : (
        <p className="cb-muted grid min-h-48 flex-1 place-items-center text-control">
          {hourlyBuckets.some(({ calls }) => calls > 0)
            ? TRENDS[metric].missing
            : hourlyBuckets.some(({ calls }) => !Number.isFinite(calls))
              ? '统计不完整，无法确认近 24 小时有没有调用'
              : '近 24 小时没有调用'}
        </p>
      )}
    </ChartCard>
  );
}
