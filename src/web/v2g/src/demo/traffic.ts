import type { InsightLog, ProxyLogBillingDetails } from '../../../api';
import { demoAccessType, demoPlatform } from './credentials';
import { connectionName, type routeFixture } from './fixtures/routes';
import { sample, type Scenario } from './fixtures/scenarios';
import { usageLog } from './fixtures/usage';
import { clientFamilyOf } from './system';

export const DEMO_LOG_COUNT = 10_000;
/** 9 个站点各带 1 个连接，按 3 个一组依次取正常、极端数值和超长文本样本。 */
const GROUPS: readonly Scenario[] = ['Normal', 'ExtremeNumbers', 'LongText'];
export const ENTITY_COUNT = GROUPS.length * 3;
export const scenarioOf = (index: number) => GROUPS[Math.floor(index / 3)];

/** 第 i 次调用是多少秒以前的：近期密集、远期稀疏，1 万次约覆盖 354 天。 */
export const ageSeconds = (index: number) => 45 + 60 * index + 0.3 * index * index;

// 真实的用量从来不平均。下面每一行加起来都是 100。
const MODEL_SHARE = [24, 14, 10, 17, 11, 8, 7, 5, 4];
const CHANNEL_SHARE = [62, 28, 10];
/** 每组模型分别由哪把密钥调用，最后一个是全局令牌。2 号只能用前 3 条路由，3 号只能用 nebula-chat- 开头的模型。 */
const KEYS = [1, 2, 3, 4, null];
const KEY_SHARE = [[45, 26, 14, 9, 6], [38, 0, 40, 12, 10], [36, 0, 0, 44, 20]];
/** 每个连接多快（毫秒），出错的占多少。5 号正在限流。 */
const LINES = [
  { speed: 900, trouble: 1 }, { speed: 3400, trouble: 4 }, { speed: 1600, trouble: 0 },
  { speed: 1100, trouble: 1 }, { speed: 1300, trouble: 48 }, { speed: 2100, trouble: 1 },
  { speed: 700, trouble: 1 }, { speed: 1900, trouble: 2 }, { speed: 2700, trouble: 1 },
];

/** 由序号算出 0 到 99 的一个数，每次打开都一样。 */
function roll(index: number, salt: number): number {
  let mix = Math.imul(index, 0x9e3779b1) ^ Math.imul(salt, 0x85ebca6b);
  mix = Math.imul(mix ^ (mix >>> 15), 0x2c1b3c6d);
  mix = Math.imul(mix ^ (mix >>> 12), 0x297a2d39);
  return ((mix ^ (mix >>> 15)) >>> 0) % 100;
}

/** 逐个试模型时花的时间，和这个连接平时的快慢差不多。 */
export const probeLatency = (accountId: number, index: number): number =>
  Math.round(LINES[accountId - 1].speed * (0.4 + roll(accountId * 31 + index, 17) / 140));

function pick(shares: readonly number[], value: number): number {
  let rest = value;
  return shares.findIndex((share) => (rest -= share) < 0);
}

type RouteFixture = ReturnType<typeof routeFixture>;
type Routes = readonly RouteFixture[];

const entityOf = (origin: number) => pick(MODEL_SHARE, roll(origin, 1));
/** 客户端自己断开的，和没有选到通道的。 */
const aborted = (index: number) => roll(index, 4) < 2;
const stranded = (index: number) => roll(index, 8) === 0;

/** 一次请求的第几次尝试用哪条通道：先按份额选，失败了依次换到剩下的。 */
function channelFor(origin: number, tries: number, routes: Routes) {
  const { channels } = routes[entityOf(origin)].record;
  const first = pick(CHANNEL_SHARE, roll(origin, 2));
  return [channels[first], ...channels.filter((_, position) => position !== first)][tries];
}

/** 上游一起出问题的时候，换过去的那条也容易失败。 */
const troubled = (index: number, tries: number, accountId: number) =>
  roll(index, 5) < LINES[accountId - 1].trouble + (tries > 0 ? 12 : 0);

/** 第 index 条失败以后，是不是换了通道接着试。接着试的那次就是紧跟在它后面的一条；最新的一条后面还没有。 */
function handedOn(index: number, routes: Routes): boolean {
  if (index === 0 || aborted(index) || roll(index, 6) >= 88 || roll(index, 5) >= 60) return false;
  const tries = triesBefore(index, routes);
  if (tries === 0 && stranded(index)) return false;
  const { account } = channelFor(index + tries, tries, routes);
  return channelFor(index + tries, tries + 1, routes) !== undefined && troubled(index, tries, account.id);
}

/** 第 index 条是同一次请求的第几次尝试，从 0 数起。 */
function triesBefore(index: number, routes: Routes): number {
  return handedOn(index + 1, routes) ? triesBefore(index + 1, routes) + 1 : 0;
}

/** 不同客户端用的接口。 */
const CALLED = new Map<string | null, string>([['codex', '/v1/responses'], ['claude_code', '/v1/messages']]);

/** 每百万输入 Token 的价格，按模型排。缓存读取打一折，缓存写入加四分之一，输出按五倍。 */
const PRICE = [2.5, 1.25, 1.25, 3, 5, 1, 2, 0.28, 0.15];
const RATIO = { cacheRead: 0.1, cacheCreation: 1.25, completion: 5 };

/** 用量怎么拆：反复发送的上下文大多命中缓存。 */
function usageOf(id: number, promptTokens: number, completionTokens: number) {
  const cacheReadTokens = Math.floor(promptTokens * (0.55 + roll(id, 14) / 260));
  const cacheCreationTokens = roll(id, 15) < 40 ? Math.floor(promptTokens * 0.06) : 0;
  return {
    promptTokens, completionTokens, totalTokens: promptTokens + completionTokens, cacheReadTokens, cacheCreationTokens,
    billablePromptTokens: promptTokens - cacheReadTokens - cacheCreationTokens, promptTokensIncludeCache: true,
  };
}

/** 折算成多少个按原价计费的输入 Token。 */
const weighed = (usage: ReturnType<typeof usageOf>) =>
  usage.billablePromptTokens + usage.cacheReadTokens * RATIO.cacheRead +
  usage.cacheCreationTokens * RATIO.cacheCreation + usage.completionTokens * RATIO.completion;

/** 一条日志的计费明细，打开详情时才读取。早期的和没有费用的没有明细。 */
export function demoBilling({ id, promptTokens, completionTokens, estimatedCost }: InsightLog): ProxyLogBillingDetails {
  if (!estimatedCost) return null;
  const usage = usageOf(id, promptTokens ?? 0, completionTokens ?? 0);
  const inputPerMillion = (estimatedCost * 1e6) / weighed(usage);
  const cost = (tokens: number, ratio: number) => (tokens * inputPerMillion * ratio) / 1e6;
  return {
    quotaType: 0, usage,
    pricing: { modelRatio: inputPerMillion / 2, completionRatio: RATIO.completion, cacheRatio: RATIO.cacheRead, cacheCreationRatio: RATIO.cacheCreation, groupRatio: 1 },
    breakdown: {
      inputPerMillion, outputPerMillion: inputPerMillion * RATIO.completion,
      cacheReadPerMillion: inputPerMillion * RATIO.cacheRead, cacheCreationPerMillion: inputPerMillion * RATIO.cacheCreation,
      inputCost: cost(usage.billablePromptTokens, 1), outputCost: cost(usage.completionTokens, RATIO.completion),
      cacheReadCost: cost(usage.cacheReadTokens, RATIO.cacheRead), cacheCreationCost: cost(usage.cacheCreationTokens, RATIO.cacheCreation),
      totalCost: estimatedCost,
    },
  };
}

/**
 * 第 index 条日志，从新到旧；负数是打开页面以后才来的。和服务器一样，一次尝试一条，在结束时写，时间到秒。
 * timeOf 是第 index 条请求什么时候结束；换了通道的那次紧接着上一次，时间由上一次推出来。
 */
export function demoLog(index: number, timeOf: (index: number) => number, routes: Routes): InsightLog {
  const tries = triesBefore(index, routes);
  const origin = index + tries;
  const entity = entityOf(origin);
  const scenario = scenarioOf(entity);
  const { record } = routes[entity];
  const channel = channelFor(origin, tries, routes);
  const { id: accountId } = channel.account;
  const id = DEMO_LOG_COUNT - index;
  const clientFamily = clientFamilyOf(roll(origin, 7));
  const client = clientFamily ? `[client:${clientFamily}] ` : '';
  const session = `[session:demo-${DEMO_LOG_COUNT - origin}]`;
  const called = CALLED.get(clientFamily) ?? '/v1/chat/completions';
  const note = (upstream: string | null, message = '') =>
    `${client}${session} [downstream:${called}] ${upstream ? `[upstream:${upstream}] [usage:upstream] ` : ''}${message}`.trim();
  const base: InsightLog = {
    ...usageLog(scenario, 0, entity),
    id, routeId: record.id, retryCount: tries, clientFamily,
    downstreamApiKeyId: KEYS[pick(KEY_SHARE[Math.floor(entity / 3)], roll(origin, 3))],
  };
  const nothing = { promptTokens: 0, completionTokens: 0, totalTokens: 0, estimatedCost: 0 };
  // 很少的几次没有选到通道，也就没有连接和站点。
  if (tries === 0 && stranded(index)) {
    return {
      ...base, ...nothing, createdAt: secondOf(timeOf(index)), channelId: null, accountId: null, siteId: null, siteName: null,
      platform: null, username: null, accessType: 'unknown', status: 'failed', httpStatus: 503,
      terminationReason: 'upstream_error', errorMessage: note(null, '没有可用的通道'), latencyMs: 12, firstByteLatencyMs: null,
    };
  }
  const { speed, trouble } = LINES[accountId - 1];
  const left = aborted(index);
  const failed = !left && troubled(index, tries, accountId);
  const done = !left && !failed;
  // 大多数差不多快，偶尔有一次很慢。
  const pace = 0.45 + roll(index, 9) / 90 + (roll(index, 10) < 6 ? 4 : 0);
  const latencyMs = Math.round(speed * (done ? pace : 0.25 + pace / 5));
  const firstByteLatencyMs = Math.round(latencyMs * (0.12 + roll(index, 11) / 400));
  const before = tries === 0 ? 0 : Date.parse(demoLog(index + 1, timeOf, routes).createdAt ?? '');
  const size = (12 + roll(origin, 12)) / 60;
  const promptTokens = Math.floor((base.promptTokens ?? 0) * size);
  // 写了多少由花的时间决定，每秒几十到一百多个；极端数值的样本照旧。
  const huge = scenario === 'ExtremeNumbers';
  const written = Math.ceil(((latencyMs - firstByteLatencyMs) / 1000) * (48 + roll(index, 13)));
  const completionTokens = huge ? Math.floor((base.completionTokens ?? 0) * size) : written;
  const limited = trouble > 20;
  // Claude 的模型只有这一种接口，其他的照客户端用的来，不一样就由这里转换。
  const upstream = record.modelPattern.startsWith('claude') ? '/v1/messages' : called === '/v1/messages' ? '/v1/responses' : called;
  return {
    ...base,
    ...(done
      ? {
          promptTokens, completionTokens, totalTokens: promptTokens + completionTokens,
          estimatedCost: huge ? (base.estimatedCost ?? 0) * size : (weighed(usageOf(id, promptTokens, completionTokens)) * PRICE[entity]) / 1e6,
        }
      : nothing),
    createdAt: secondOf(tries === 0 ? timeOf(index) : before + latencyMs + 400),
    status: done ? 'success' : handedOn(index, routes) ? 'retried' : 'failed',
    httpStatus: failed ? (limited ? 429 : 503) : 200,
    terminationReason: left ? 'client_abort' : done ? 'completed' : 'upstream_error',
    errorMessage: note(upstream, left ? '客户端断开了连接' : done ? '' : limited ? '模拟上游限流，请稍后再试' : '模拟上游暂不可用'),
    channelId: channel.id,
    accountId,
    siteId: channel.site.id,
    siteName: sample(scenarioOf(accountId - 1), accountId - 1).site,
    platform: demoPlatform(accountId),
    username: connectionName(accountId),
    accessType: demoAccessType(accountId),
    latencyMs,
    firstByteLatencyMs,
  };
}

const secondOf = (at: number) => new Date(Math.floor(at / 1000) * 1000).toISOString();

/** 打开页面以后，每隔几秒来一次调用。从新到旧。 */
export function arrivals(openedAt: number, now: number, routes: Routes): InsightLog[] {
  const count = Math.min(400, Math.floor((now - openedAt - 4000) / 9000) + 1);
  const timeOf = (index: number) => (index < 0 ? openedAt + 4000 + (-1 - index) * 9000 : openedAt - ageSeconds(index) * 1000);
  return Array.from({ length: Math.max(0, count) }, (_, index) => demoLog(-1 - index, timeOf, routes)).reverse();
}
