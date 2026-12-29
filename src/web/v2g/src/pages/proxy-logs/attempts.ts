import { useDomainResource } from '@/app/domainResources';
import { api, type InsightLog, type InsightLogsResponse } from '../../../../api';
import { parseServerUtcDateTime } from '../../../../domain/displayFormat';
import { parseProxyLogMetadata } from '../../../../../shared/proxyLogMeta.js';

/*
 * 一次请求失败后会换一条通道再试，每次尝试各写一条日志，彼此没有共同的编号。
 * 只在同一会话、路由内按密钥、模型、客户端、第几次和时间核对。没有会话或对不准的不连。
 */

const triesOf = (log: InsightLog) => log.retryCount ?? 0;
const isTerminal = (log: InsightLog) => log.status === 'success' || log.terminationReason === 'client_abort';
const metadataOf = (log: InsightLog) => parseProxyLogMetadata(log.errorMessage ?? '');
/** 日志在一次尝试结束时写。 */
const endOf = (log: InsightLog) => parseServerUtcDateTime(log.createdAt)?.getTime() ?? Number.NaN;
const startOf = (log: InsightLog) => endOf(log) - (log.latencyMs ?? 0);

/** 下一次开始和上一次结束最多差多少毫秒。时间只记到秒，成功的还要等用量算完才写。 */
const EARLY = 2_000;
const LATE = 8_000;

/** next 是不是接着 previous 再试的那一次。 */
function follows(previous: InsightLog, next: InsightLog): boolean {
  if (isTerminal(previous)) return false;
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
  return !isTerminal(last) && last.channelId !== null;
}

const PAGE = 100;
const LIMIT = PAGE * 3;

/** 终态只需留出前驱的时间误差，其他尝试的后继可能几分钟后才写完。 */
export function candidateWindow(trip: readonly InsightLog[]) {
  let from = Infinity;
  let to = -Infinity;
  for (const attempt of trip) {
    from = Math.min(from, startOf(attempt) - LATE - 1_000);
    to = Math.max(to, endOf(attempt) + (isTerminal(attempt) ? EARLY + 1_000 : 600_000));
  }
  return { from, to };
}

/** 同一把密钥、同一个模型在一段时间里的日志。太多时对不准，不如不找。 */
async function nearby(log: InsightLog, from: number, to: number, signal: AbortSignal): Promise<InsightLog[] | null> {
  const found: InsightLog[] = [];
  let expected: number | undefined;
  let snapshot: InsightLogsResponse['snapshot'] | undefined;
  for (let offset = 0; offset < LIMIT; offset += PAGE) {
    const page: InsightLogsResponse = await api.getInsightLogs(
      {
        limit: PAGE,
        offset,
        search: log.modelRequested ?? undefined,
        downstreamApiKeyId: log.downstreamApiKeyId ?? undefined,
        clientFamily: log.clientFamily ?? undefined,
        from: new Date(from).toISOString(),
        to: new Date(to).toISOString(),
        ...snapshot,
      },
      { signal },
    );
    const { items, total } = page;
    snapshot ??= page.snapshot;
    expected ??= total;
    if (total > LIMIT || total !== expected) return null;
    found.push(...items);
    if (found.length === total) return new Set(found.map(({ id }) => id)).size === total ? found : null;
    if (items.length !== PAGE || found.length > total) return null;
  }
  return null;
}

/** 只从完整窗口里配对。找到更早或更晚的尝试时，扩大窗口重新核对两端。 */
async function findMissing(log: InsightLog, range: ReturnType<typeof candidateWindow>, signal: AbortSignal): Promise<InsightLog[]> {
  let { from, to } = range;
  while (Number.isFinite(from) && Number.isFinite(to)) {
    const rows = await nearby(log, from, to, signal);
    if (!rows?.some(({ id }) => id === log.id)) break;
    const trip = tripOf(log, rows);
    const required = candidateWindow(trip);
    if (required.from >= from && required.to <= to) return trip;
    from = Math.min(from, required.from);
    to = Math.max(to, required.to);
  }
  return [log];
}

/** 分页和筛选都可能隐藏其他候选。页内推断只用来圈定查询范围，不能证明关联唯一。 */
export function useAttempts(log: InsightLog | null, rows: readonly InsightLog[], filtered: boolean): readonly InsightLog[] {
  const known = log && metadataOf(log).sessionId ? tripOf(log, filtered ? [] : rows) : [];
  const range = known.length && (known.length > 1 || startsLate(known) || endsOpen(known)) ? candidateWindow(known) : null;
  const found = useDomainResource(
    ['usage'],
    (signal) => findMissing(log!, range!, signal),
    { enabled: !!range, resourceKey: `${log?.id}:${range?.from}:${range?.to}` },
  );
  if (!log) return [];
  return found.status === 'ready' && !found.refreshing && found.data ? found.data : [log];
}
