import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { useDomainResource } from '@/app/domainResources';
import { LineChart } from '@/components/liquid-charts/liquid/charts/line';
import { ErrorText } from '@/components/shared/ErrorText';
import { LampRow, type LampState } from '@/components/shared/Lamps';
import { Button } from '@/components/ui/button';
import { CorbelSegmented } from '@/components/ui/corbel-dashboard';
import { buildLiquidChartConfig, useCorbelPalette } from '@/state/theme';
import { api } from '../../../../api';
import { formatDurationMs, formatInteger, formatTimeLocal, formatUsd } from '../../../../domain/displayFormat';
import { CardTotal, ChartCard } from './ChartCard';
import { spendDecimals } from './dashboardPresentation';

interface AvailabilityBucket {
  startUtc: string;
  totalRequests: number;
  successCount: number;
  availabilityPercent: number | null;
}
export interface SiteAvailability {
  siteId: number;
  siteName: string;
  totalRequests: number;
  availabilityPercent: number | null;
  averageLatencyMs: number | null;
  buckets: AvailabilityBucket[];
}
export interface WeeklyModel {
  model: string;
  calls: number;
  spend: number;
}
export interface SiteTrendDay {
  date: string;
  sites: Record<string, { spend: number; calls: number }>;
}

/** 近 24 小时的站点可用性和近 7 天的模型排行。 */
export function useDashboardHistory(enabled: boolean) {
  return useDomainResource(
    ['usage', 'sites'],
    async (signal) =>
      (await api.getDashboardInsights(undefined, { signal })) as {
        siteAvailability: SiteAvailability[];
        modelAnalysis: { callRanking: WeeklyModel[] };
      },
    { enabled, pollIntervalMs: 60_000 },
  );
}

/** 一小时内成功的比例对应的灯。没有请求时是暗的。 */
export function availabilityState(percent: number | null): LampState {
  if (percent === null) return 'off';
  if (percent >= 95) return 'on';
  return percent >= 50 ? 'warn' : 'error';
}

/** 消耗或调用最多的几个站点各占一条线，其余合成“其他”。 */
export function siteTrendSeries(days: readonly SiteTrendDay[], metric: 'spend' | 'calls', limit = 4) {
  const totals = new Map<string, number>();
  for (const day of days)
    for (const [name, value] of Object.entries(day.sites))
      totals.set(name, (totals.get(name) ?? 0) + value[metric]);
  const names = [...totals].filter(([, value]) => value > 0).sort((a, b) => b[1] - a[1]).map(([name]) => name);
  // 只多出一个站点时直接画出来，不用“其他”代替。
  const shown = names.length > limit + 1 ? names.slice(0, limit) : names;
  const rest = names.slice(shown.length);
  const series = shown.map((name, index) => ({ key: `site${index}`, label: name, translate: false }));
  if (rest.length > 0) series.push({ key: 'rest', label: '其他', translate: true });
  const rows = days.map((day) => {
    const row: { date: string } & Record<string, string | number> = { date: day.date.slice(5) };
    shown.forEach((name, index) => {
      row[`site${index}`] = day.sites[name]?.[metric] ?? 0;
    });
    if (rest.length > 0) row.rest = rest.reduce((sum, name) => sum + (day.sites[name]?.[metric] ?? 0), 0);
    return row;
  });
  return { series, rows, total: [...totals.values()].reduce((sum, value) => sum + value, 0) };
}

function Status({ error, onRetry }: { error: Error | null; onRetry: () => void }) {
  if (!error) return <p role="status" className="cb-muted text-sm">正在读取…</p>;
  return (
    <div className="flex flex-wrap items-center gap-3">
      <p role="alert" className="cb-muted text-sm">
        <ErrorText error={error} expandable />
      </p>
      <Button size="sm" variant="secondary" onClick={onRetry}>重试</Button>
    </div>
  );
}

const COLLAPSED = 7;

export function AvailabilityCard({ index, history }: {
  index: number;
  history: ReturnType<typeof useDashboardHistory>;
}) {
  const [all, setAll] = useState(false);
  // 请求多的在前，近 24 小时没用过的不列。
  const sites = (history.data?.siteAvailability ?? [])
    .filter((site) => site.totalRequests > 0)
    .sort((a, b) => b.totalRequests - a.totalRequests);
  return (
    <ChartCard
      index={index}
      title="24h 站点可用性"
      className="@[1100px]:col-span-6"
      controls={sites.length > COLLAPSED && (
        <Button variant="ghost" size="sm" aria-expanded={all} onClick={() => setAll(!all)}>
          {all ? '收起' : `全部 ${sites.length}`}
        </Button>
      )}
    >
      {!history.data ? (
        <Status error={history.error} onRetry={() => void history.reload()} />
      ) : sites.length === 0 ? (
        <p className="cb-muted text-sm">近 24 小时没有调用</p>
      ) : (
        <ul className="divide-y divide-[var(--cb-line)]">
          {sites.slice(0, all ? undefined : COLLAPSED).map((site) => (
            <li key={site.siteId}>
              <Link
                to={`/sites?q=${encodeURIComponent(site.siteName)}`}
                className="cb-row -mx-2 grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 gap-y-1.5 rounded-xl px-2 py-2.5 focus-visible:outline-2 focus-visible:outline-ring sm:grid-cols-[minmax(0,1fr)_auto_6.5rem]"
              >
                <span translate="no" title={site.siteName} className="truncate text-control font-semibold">
                  {site.siteName}
                </span>
                <LampRow
                  className="flex-nowrap! max-sm:order-last max-sm:col-span-2"
                  items={site.buckets.map((bucket) => ({
                    id: bucket.startUtc,
                    name: formatTimeLocal(bucket.startUtc),
                    state: availabilityState(bucket.availabilityPercent),
                    status: bucket.totalRequests > 0
                      ? `${formatInteger(bucket.totalRequests)} 次，成功 ${formatInteger(bucket.successCount)} 次`
                      : '没有调用',
                  }))}
                />
                <span
                  title={`${formatInteger(site.totalRequests)} 次调用`}
                  className="flex items-baseline justify-end gap-2 tabular-nums"
                >
                  {site.averageLatencyMs !== null && (
                    <span className="cb-faint text-xs">{formatDurationMs(site.averageLatencyMs)}</span>
                  )}
                  <span className="text-control font-semibold">{Math.floor(site.availabilityPercent ?? 0)}%</span>
                </span>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </ChartCard>
  );
}

const TREND_DAYS: readonly { id: '7' | '30' | '90'; label: string }[] = [
  { id: '7', label: '7 天' },
  { id: '30', label: '30 天' },
  { id: '90', label: '90 天' },
];
const TREND_METRICS: readonly { id: 'spend' | 'calls'; label: string }[] = [
  { id: 'spend', label: '消耗' },
  { id: 'calls', label: '调用' },
];

export function SiteTrendCard({ index }: { index: number }) {
  const palette = useCorbelPalette();
  const [days, setDays] = useState<'7' | '30' | '90'>('7');
  const [metric, setMetric] = useState<'spend' | 'calls'>('spend');
  const resource = useDomainResource(
    ['usage', 'sites'],
    async (signal) => (await api.getSiteTrend(Number(days), { signal })) as { trend: SiteTrendDay[] },
    { resourceKey: days, pollIntervalMs: 60_000 },
  );
  const { series, rows, total } = useMemo(
    () => siteTrendSeries(resource.data?.trend ?? [], metric),
    [resource.data, metric],
  );
  const config = useMemo(
    () => buildLiquidChartConfig(palette, series.map((entry, colorIndex) => ({ ...entry, colorIndex }))),
    [palette, series],
  );
  const decimals = spendDecimals(rows.flatMap((row) => series.map((entry) => Number(row[entry.key]))));
  return (
    <ChartCard
      index={index}
      title="站点趋势"
      className="@[1100px]:col-span-6"
      controls={
        <>
          <CardTotal metric={metric} value={total} />
          <CorbelSegmented small label="站点趋势范围" items={TREND_DAYS} value={days} onChange={setDays} />
          <CorbelSegmented small label="站点趋势指标" items={TREND_METRICS} value={metric} onChange={setMetric} />
        </>
      }
    >
      {!resource.data ? (
        <Status error={resource.error} onRetry={() => void resource.reload()} />
      ) : (
        <LineChart
          key={`site-trend-${days}-${metric}-${palette}`}
          data={rows}
          config={config}
          xKey="date"
          series={series.map((entry) => entry.key)}
          format={metric === 'spend'
            ? { kind: 'currency', decimals }
            : { kind: 'number', decimals: 0, unit: '次' }}
          tickFormat={metric === 'spend' && decimals > 2 ? (value: number) => formatUsd(value) : undefined}
          endLabels={false}
          legend="auto"
          includeZero
          height={264}
          empty={series.length === 0 ? '暂无数据' : false}
          label={metric === 'spend' ? '各站点每日消耗' : '各站点每日调用次数'}
        />
      )}
    </ChartCard>
  );
}
