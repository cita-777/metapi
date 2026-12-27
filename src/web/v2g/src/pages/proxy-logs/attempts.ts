import { useDomainResource } from '@/app/domainResources';
import { api, type InsightLog } from '../../../../api';
import { parseServerUtcDateTime } from '../../../../domain/displayFormat';
import { parseProxyLogMetadata } from '../../../../../shared/proxyLogMeta.js';

/*
 * 一次请求失败后会换一条通道再试，每次尝试各写一条日志，彼此没有共同的编号。
 * 只在同一会话、路由内按密钥、模型、客户端、第几次和时间核对。没有会话或对不准的不连。
 */

const triesOf = (log: InsightLog) => log.retryCount ?? 0;
const metadataOf = (log: InsightLog) => parseProxyLogMetadata(log.errorMessage ?? '');
/** 日志在一次尝试结束时写。 */
const endOf = (log: InsightLog) => parseServerUtcDateTime(log.createdAt)?.getTime() ?? Number.NaN;
const startOf = (log: InsightLog) => endOf(log) - (log.latencyMs ?? 0);

/** 下一次开始和上一次结束最多差多少毫秒。时间只记到秒，成功的还要等用量算完才写。 */
const EARLY = 2_000;
const LATE = 8_000;

/** next 是不是接着 previous 再试的那一次。 */
function follows(previous: InsightLog, next: InsightLog): boolean {
  if (previous.status === 'success' || previous.terminationReason === 'client_abort') return false;
  if (triesOf(next) !== triesOf(previous) + 1) return false;
  if (previous.channelId === null || previous.channelId === next.channelId) return false;
  if (previous.routeId !== next.routeId || previous.modelRequested !== next.modelRequested) return false;
  if (previous.downstreamApiKeyId !== next.downstreamApiKeyId || previous.clientFamily !== next.clientFamily) return false;
  const before = metadataOf(previous);
  const after = metadataOf(next);
  if (!before.sessionId || before.sessionId !== after.sessionId) return false;
  if (before.downstreamPath && after.downstreamPath && before.downstreamPath !== after.downstreamPath) return false;
  const gap = startOf(next) - endOf(previous);
  return gap >= -EARLY && gap <= LATE;
}

/** 每次失败后是哪一条接着试的。两边都只有一个对得上才算。 */
function handOvers(logs: readonly InsightLog[]): Map<number, InsightLog> {
  const found = new Map<number, InsightLog>();
  const retries = logs.filter((log) => triesOf(log) > 0);
  for (const next of retries) {
    const [previous, another] = logs.filter((log) => follows(log, next));
    if (!previous || another) continue;
    if (retries.every((log) => log === next || !follows(previous, log))) found.set(previous.id, next);
  }
  return found;
}

/** 失败后换到别的通道的，结果写成 retried，和没人接手的失败分开。next 是接手的那一条。 */
export function settleAttempts(logs: readonly InsightLog[]) {
  const next = handOvers(logs);
  return {
    next,
    logs: next.size === 0 ? logs : logs.map((log) => (next.has(log.id) ? { ...log, status: 'retried' } : log)),
  };
}

/** log 所在的那次请求，从第一次尝试排到最后一次。 */
function tripOf(log: InsightLog, logs: readonly InsightLog[]): InsightLog[] {
  const all = [...new Map([...logs, log].map((item) => [item.id, item])).values()];
  const next = handOvers(all);
  const trip = [log];
  for (;;) {
    const before = all.find((item) => next.get(item.id)?.id === trip[0].id);
    if (!before) break;
    trip.unshift(before);
  }
  for (;;) {
    const after = next.get(trip[trip.length - 1].id);
    if (!after) return trip;
    trip.push(after);
  }
}

/** 前面还有没找到的尝试。 */
const startsLate = (trip: readonly InsightLog[]) => triesOf(trip[0]) > 0;
/** 最后一次失败了，可能还有接手的。 */
function endsOpen(trip: readonly InsightLog[]): boolean {
  const last = trip[trip.length - 1];
  return last.status !== 'success' && last.terminationReason !== 'client_abort' && last.channelId !== null;
}

const PAGE = 100;

/** 同一把密钥、同一个模型在一段时间里的日志。太多时对不准，不如不找。 */
async function nearby(log: InsightLog, from: number, to: number, signal: AbortSignal): Promise<InsightLog[]> {
  const found: InsightLog[] = [];
  for (let offset = 0; offset < PAGE * 3; offset += PAGE) {
    const { items, total } = await api.getInsightLogs(
      {
        limit: PAGE,
        offset,
        search: log.modelRequested ?? undefined,
        downstreamApiKeyId: log.downstreamApiKeyId ?? undefined,
        clientFamily: log.clientFamily ?? undefined,
        from: new Date(from).toISOString(),
        to: new Date(to).toISOString(),
      },
      { signal },
    );
    found.push(...items);
    if (found.length >= total) return found;
  }
  return [];
}

/** 向服务器要缺的那几次。上一次结束时这一次刚开始；下一次可能要跑好几分钟才写日志。 */
async function findMissing(log: InsightLog, rows: readonly InsightLog[], signal: AbortSignal): Promise<InsightLog[]> {
  let known = [...rows];
  let trip = tripOf(log, known);
  while (startsLate(trip)) {
    const at = startOf(trip[0]);
    if (Number.isNaN(at)) break;
    known = [...known, ...(await nearby(log, at - LATE - 1_000, at + EARLY + 1_000, signal))];
    const longer = tripOf(log, known);
    if (longer.length === trip.length) break;
    trip = longer;
  }
  while (endsOpen(trip)) {
    const at = endOf(trip[trip.length - 1]);
    if (Number.isNaN(at)) break;
    known = [...known, ...(await nearby(log, at - EARLY, at + 600_000, signal))];
    const longer = tripOf(log, known);
    if (longer.length === trip.length) break;
    trip = longer;
  }
  return trip;
}

/** 筛选可能隐藏其他候选。此时只从当前记录出发，向服务器查询附近的完整记录。 */
export function useAttempts(log: InsightLog | null, rows: readonly InsightLog[], filtered: boolean): readonly InsightLog[] {
  const candidates = filtered ? [] : rows;
  const known = log ? tripOf(log, candidates) : [];
  const partial = !!log && !!metadataOf(log).sessionId && (startsLate(known) || endsOpen(known));
  const found = useDomainResource(
    ['usage'],
    async (signal) => ({ id: log!.id, logs: await findMissing(log!, candidates, signal) }),
    { enabled: partial, resourceKey: `${log?.id}:${filtered}` },
  ).data;
  return log && found?.id === log.id ? tripOf(log, [...candidates, ...found.logs]) : known;
}
