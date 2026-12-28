import type { LampItem, LampState } from '@/components/shared/Lamps';
import { formatInteger, formatTimeLocal } from '../../../../domain/displayFormat';
import type { DashboardProjection } from './dashboardPresentation';

export const TREND_METRICS = ['spend', 'calls', 'tokens'] as const;
export type TrendMetric = (typeof TREND_METRICS)[number];

type Bucket = DashboardProjection['corbel']['hourlyBuckets'][number];

const HOUR = 3_600_000;
/** 偶尔失败一两次不算，这一小时失败得多才变琥珀。 */
const OFTEN = { times: 3, share: 0.2 };

/** 一根灯柱说的是一个小时。 */
export interface TrendHour extends LampItem {
  start: number;
  end: number;
  /** 当前指标的数。统计不完整时没有。 */
  value: number;
  calls: number;
  failed: number;
}

function stateOf(calls: number, failed: number): LampState {
  if (!(calls > 0)) return 'off';
  if (failed * 2 >= calls) return 'error';
  return failed >= OFTEN.times && failed >= calls * OFTEN.share ? 'warn' : 'on';
}

/** 把每小时的统计变成灯柱：高度是用量，颜色是有没有大量失败。 */
export function trendHours(
  buckets: readonly Bucket[],
  metric: TrendMetric,
  format: (value: number) => string,
): TrendHour[] {
  const peak = buckets.reduce((most, bucket) => (Number.isFinite(bucket[metric]) ? Math.max(most, bucket[metric]) : most), 0);
  return buckets.map((bucket) => {
    const start = Date.parse(bucket.fullLabel);
    const end = start + HOUR;
    const { calls } = bucket;
    const value = bucket[metric];
    const known = Number.isFinite(value);
    const failed = calls > 0 && bucket.successRate !== null ? Math.round(calls * (1 - bucket.successRate / 100)) : 0;
    return {
      id: bucket.id,
      start,
      end,
      name: `${formatTimeLocal(bucket.fullLabel)}–${formatTimeLocal(Number.isFinite(end) ? new Date(end).toISOString() : null)}`,
      state: stateOf(calls, failed),
      status: [
        known ? format(value) : '统计不完整',
        metric !== 'calls' && Number.isFinite(calls) && `${formatInteger(calls)} 次调用`,
        failed > 0 && `${formatInteger(failed)} 次失败`,
      ].filter(Boolean).join('，'),
      level: known && peak > 0 ? value / peak : 0,
      value,
      calls,
      failed,
    };
  });
}

/** 本地时间的 0、6、12、18 点落在横轴的什么位置，0 到 1。太靠边的不写。 */
export function clockTicks(start: number, end: number): { at: number; label: string }[] {
  const ticks: { at: number; label: string }[] = [];
  const time = new Date(start);
  time.setMinutes(0, 0, 0);
  for (; time.getTime() < end; time.setHours(time.getHours() + 1)) {
    const at = (time.getTime() - start) / (end - start);
    if (time.getHours() % 6 === 0 && at > 0.04 && at < 0.96) ticks.push({ at, label: formatTimeLocal(time.toISOString()) });
  }
  return ticks;
}
