import type { DownstreamApiKeyTrendBucket } from "../../../../api";
import type { LampItem, LampState } from "@/components/shared/Lamps";

export type TrendRange = "24h" | "7d" | "all";

export interface TrendTotals {
  requests: number;
  success: number;
  failed: number;
  tokens: number;
  cost: number;
  unknownTokens: number;
  unknownCost: number;
}

export interface TrendSlot extends LampItem, TrendTotals {
  /** 这一格从什么时候开始，到什么时候为止（不含）。 */
  start: number;
  end: number;
}

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
/** “全部”最多画这么多格，再长就把几天合成一格。 */
const MAX_SLOTS = 60;

const NONE: TrendTotals = { requests: 0, success: 0, failed: 0, tokens: 0, cost: 0, unknownTokens: 0, unknownCost: 0 };

function add(sum: TrendTotals, bucket: DownstreamApiKeyTrendBucket): TrendTotals {
  return {
    requests: sum.requests + bucket.totalRequests,
    success: sum.success + bucket.successRequests,
    failed: sum.failed + bucket.failedRequests,
    tokens: sum.tokens + bucket.totalTokens,
    cost: sum.cost + bucket.totalCost,
    unknownTokens: sum.unknownTokens + bucket.unknownTokensRequests,
    unknownCost: sum.unknownCost + bucket.unknownCostRequests,
  };
}

export function trendTotals(buckets: readonly DownstreamApiKeyTrendBucket[]): TrendTotals {
  return buckets.reduce(add, NONE);
}

/** 没有调用时灯是暗的；一半以上失败为红，有失败为琥珀。 */
function slotState({ requests, failed }: TrendTotals): LampState {
  if (requests === 0) return "off";
  if (failed * 2 >= requests) return "error";
  return failed > 0 ? "warn" : "on";
}

const two = (value: number) => String(value).padStart(2, "0");

/** 几号几点到几点，例如“12/27 09:00–15:00”。隔天的后面也写日期，正好到零点写 24:00。 */
function hoursLabel(start: number, end: number): string {
  const from = new Date(start);
  const to = new Date(end);
  const day = (date: Date) => `${date.getMonth() + 1}/${date.getDate()}`;
  const time = (date: Date) => `${two(date.getHours())}:${two(date.getMinutes())}`;
  const midnight = day(new Date(end - 1)) === day(from) && time(to) === "00:00";
  const until = midnight ? "24:00" : day(to) === day(from) ? time(to) : `${day(to)} ${time(to)}`;
  return `${day(from)} ${time(from)}–${until}`;
}

/** 哪一天，或者从哪天到哪天。跨年的两头都写年份。 */
function daysLabel(start: number, end: number): string {
  const from = new Date(start);
  const to = new Date(end - 1);
  const day = (date: Date) => `${date.getMonth() + 1}/${date.getDate()}`;
  const full = (date: Date) => `${date.getFullYear()}/${day(date)}`;
  if (from.toDateString() === to.toDateString()) return full(from);
  return `${full(from)}–${from.getFullYear() === to.getFullYear() ? day(to) : full(to)}`;
}

/** 各格的起点和最后一格的终点。计数、标签和日志筛选共用同一组边界。 */
function boundaries(range: TrendRange, now: number, first: number): number[] {
  const today = new Date(now);
  if (range !== "all") {
    const count = range === "24h" ? 24 : 28;
    // 按当前偏移取本地整点，保留夏令时回拨后第二个同名小时。24h 按实际经过的小时倒推。
    const offset = today.getTimezoneOffset() * 60_000;
    const hour = Math.floor((now - offset) / HOUR) * HOUR + offset;
    // 7 天把服务端的小时桶按本地 0、6、12、18 点合并，跨夏令时的一格可以是 5 或 7 小时。
    const block = Math.floor(today.getHours() / 6) * 6;
    return Array.from({ length: count + 1 }, (_, index) => {
      const steps = index - count + 1;
      const at = range === "24h"
        ? hour + steps * HOUR
        : new Date(today.getFullYear(), today.getMonth(), today.getDate(), block + steps * 6).getTime();
      // 滚动窗口可能还覆盖前一格里的桶，首格向前扩展，后续边界不变。
      return index === 0 ? Math.min(first, at) : at;
    });
  }

  // 用本地年月日计算相隔的日历天数。每格从本地零点开始，切换夏令时的那天可能只有 23 或多达 25 小时。
  const dayNumber = (date: Date) => Date.UTC(date.getFullYear(), date.getMonth(), date.getDate()) / DAY;
  const days = Math.max(1, dayNumber(today) - dayNumber(new Date(first)) + 1);
  const width = Math.ceil(days / MAX_SLOTS);
  const count = Math.ceil(days / width);
  return Array.from({ length: count + 1 }, (_, index) =>
    new Date(today.getFullYear(), today.getMonth(), today.getDate() + 1 - (count - index) * width).getTime(),
  );
}

/** 服务器不返回没有调用的时段，这里补齐，让灯柱的位置对应时间。 */
export function trendSlots(
  buckets: readonly DownstreamApiKeyTrendBucket[],
  range: TrendRange,
  now = Date.now(),
): TrendSlot[] {
  const rows = buckets.flatMap((bucket) => {
    const time = bucket.startUtc ? Date.parse(bucket.startUtc) : NaN;
    return Number.isFinite(time) ? [{ time, bucket }] : [];
  });
  if (rows.length === 0) return [];
  const first = rows.reduce((earliest, row) => Math.min(earliest, row.time), Infinity);
  const edges = boundaries(range, now, first);
  const slots = edges.slice(1).map((end, index) => ({ start: edges[index]!, end, totals: NONE }));
  for (const { time, bucket } of rows) {
    const slot = slots.find(({ end }) => time < end) ?? slots.at(-1)!;
    slot.totals = add(slot.totals, bucket);
  }
  const peak = slots.reduce((most, { totals }) => Math.max(most, totals.requests), 0);
  return slots.map(({ start, end, totals: slot }) => {
    return {
      ...slot,
      id: String(start),
      start,
      end,
      name: range === "all" ? daysLabel(start, end) : hoursLabel(start, end),
      state: slotState(slot),
      status: slot.requests === 0 ? "没有调用" : `${slot.requests} 次请求${slot.failed > 0 ? `，${slot.failed} 次失败` : ""}`,
      level: peak > 0 ? slot.requests / peak : 0,
    };
  });
}
