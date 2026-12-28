import type { InsightLog } from '../../../../api';

/** 一页日志共用的一把尺：量到多久为止，多久一格。单位都是毫秒。 */
export interface TimeScale {
  cap: number;
  step: number;
}

/** 可以选的几把尺，刻度都是整数，不超过四格。 */
const SCALES: readonly TimeScale[] = [
  { cap: 1_000, step: 500 },
  { cap: 2_000, step: 1_000 },
  { cap: 3_000, step: 1_000 },
  { cap: 4_000, step: 2_000 },
  { cap: 6_000, step: 2_000 },
  { cap: 10_000, step: 5_000 },
  { cap: 15_000, step: 5_000 },
  { cap: 20_000, step: 10_000 },
  { cap: 30_000, step: 10_000 },
  { cap: 60_000, step: 20_000 },
  { cap: 90_000, step: 30_000 },
  { cap: 120_000, step: 60_000 },
  { cap: 180_000, step: 60_000 },
  { cap: 300_000, step: 100_000 },
];

/** 选一把量得下九成调用的尺。个别特别慢的画到头为止，数字照写，不让其他的都缩成一点。 */
export function timeScale(logs: readonly Pick<InsightLog, 'latencyMs'>[]): TimeScale {
  const times = logs
    .map(({ latencyMs }) => latencyMs ?? 0)
    .filter((ms) => ms > 0)
    .sort((left, right) => left - right);
  const most = times[Math.ceil(times.length * 0.9) - 1] ?? 0;
  return SCALES.find(({ cap }) => cap >= most) ?? SCALES[SCALES.length - 1]!;
}

/** 从 0 到头的每一条刻度。 */
export const ticksOf = ({ cap, step }: TimeScale): number[] =>
  Array.from({ length: Math.round(cap / step) + 1 }, (_, index) => index * step);

/**
 * 一次调用在尺子上的位置，都是 0 到 1：等到第一个字是哪里，结束是哪里。
 * 没有首字时间的（非流式、没连上的）只有一段。
 */
export function spanOf(
  { latencyMs, firstByteLatencyMs }: Pick<InsightLog, 'latencyMs' | 'firstByteLatencyMs'>,
  { cap }: TimeScale,
): { first: number; end: number; beyond: boolean } {
  const total = Math.max(0, latencyMs ?? 0);
  const waited = firstByteLatencyMs ?? 0;
  return {
    first: waited > 0 && waited < total ? Math.min(1, waited / cap) : 0,
    end: Math.min(1, total / cap),
    beyond: total > cap,
  };
}
