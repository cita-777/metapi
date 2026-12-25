import type { DownstreamApiKeyTrendBucket } from "../../../../api";
import type { LampItem, LampState } from "@/components/shared/Lamps";
import { formatDateTimeMinuteLocal } from "../../../../domain/displayFormat";

export type TrendRange = "24h" | "7d" | "all";

export interface TrendTotals {
  requests: number;
  success: number;
  failed: number;
  tokens: number;
  cost: number;
}

export interface TrendSlot extends LampItem, TrendTotals {
  /** 这一格从什么时候开始。 */
  start: number;
}

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
/** “全部”最多画这么多格，再长就把几天合成一格。 */
const MAX_SLOTS = 60;

const NONE: TrendTotals = { requests: 0, success: 0, failed: 0, tokens: 0, cost: 0 };

function add(sum: TrendTotals, bucket: DownstreamApiKeyTrendBucket): TrendTotals {
  return {
    requests: sum.requests + bucket.totalRequests,
    success: sum.success + bucket.successRequests,
    failed: sum.failed + bucket.failedRequests,
    tokens: sum.tokens + bucket.totalTokens,
    cost: sum.cost + bucket.totalCost,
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

function dayLabel(at: number): string {
  // 加两小时再取日期，夏令时切换后也不会写成前一天。
  return new Intl.DateTimeFormat("zh-CN", { year: "numeric", month: "long", day: "numeric" }).format(at + 2 * HOUR);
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
  const daily = range === "all";
  // “全部”的时段从本地零点开始，其余从整点开始。
  const end = daily ? new Date(now).setHours(24, 0, 0, 0) : Math.floor(now / HOUR) * HOUR + HOUR;
  let width = range === "24h" ? HOUR : 6 * HOUR;
  let count = range === "24h" ? 24 : 28;
  if (daily) {
    // reduce 而不是展开，记录很多时不会超出参数个数上限。
    const first = rows.reduce((earliest, row) => Math.min(earliest, row.time), Infinity);
    const days = Math.max(1, Math.round((end - first) / DAY));
    width = Math.ceil(days / MAX_SLOTS) * DAY;
    count = Math.ceil((days * DAY) / width);
  }
  const start = end - count * width;
  // 夏令时切换后，本地零点会偏一小时。
  const slack = daily ? 2 * HOUR : 0;
  const slots = Array.from({ length: count }, () => NONE);
  for (const { time, bucket } of rows) {
    // 刚过整点时，最早的一个时段会略早于窗口，算进第一格。
    const index = Math.max(0, Math.min(count - 1, Math.floor((time - start + slack) / width)));
    slots[index] = add(slots[index] ?? NONE, bucket);
  }
  const peak = slots.reduce((most, slot) => Math.max(most, slot.requests), 0);
  return slots.map((slot, index) => {
    const at = start + index * width;
    return {
      ...slot,
      id: String(at),
      start: at,
      name: daily ? dayLabel(at) : formatDateTimeMinuteLocal(new Date(at).toISOString()),
      state: slotState(slot),
      status: slot.requests === 0 ? "没有调用" : `${slot.requests} 次请求${slot.failed > 0 ? `，${slot.failed} 次失败` : ""}`,
      level: peak > 0 ? slot.requests / peak : 0,
    };
  });
}
