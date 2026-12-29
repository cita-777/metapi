import { useEffect, useRef, useState } from 'react';
import { useIsPresent } from 'motion/react';
import { api, type RouteDraftPreview } from '../../../../api';
import { isAbortError } from '../../../../components/useAsyncResource';
import {
  buildChannelPriorityBuckets,
  candidateOf,
  routeKind,
  routePayload,
  type RouteChannel,
  type RouteConnection,
  type RouteItem,
} from './routePresentation';
import { ratesOf, sharesOf, type Rates } from './weights';

/** 轮询和稳定优先没有固定的概率，看这么多次请求各分到几次。 */
const REQUESTS = 100;
/** 连续改动时，停下来再算。 */
const SETTLE = 250;

type Basis = Pick<RouteItem, 'decision' | 'previewChannelIds'>;

interface Answer {
  protocol?: RouteDraftPreview['protocol'];
  /** 按什么算出来的，和现在的不同就是旧的。 */
  key: string | null;
  /** 除了权重还按什么算。只改了权重时，比例自己就能算准。 */
  shape: string | null;
  /** 每条通道分到百分之几。刚切换协议时还不知道哪些通道能分到请求。 */
  shares: ReadonlyMap<string, number> | null;
  /** 同样的权重在每条通道上值多少。 */
  rates: Rates;
  /** 打开时可用的列表快照。收到预览结果后不再读列表里的判断。 */
  listed?: RouteItem['decision'];
  basis?: Basis;
  /** 失败只属于这次请求，不能把上次成功的结果标成这次的。 */
  error?: { key: string; reason: string | Error };
}

const UNKNOWN: Answer = { key: null, shape: null, shares: null, rates: new Map() };

/** 只改权重时通道资格仍有效，但最终选择和可用通道的原因里可能写着旧概率。 */
function eligibilityOf(decision: RouteItem['decision']): RouteItem['decision'] {
  if (!decision) return undefined;
  const candidates = decision.candidates.flatMap((candidate) => {
    if (!candidate.eligible || candidate.protocolDisposition || candidate.avoidedByRecentFailure) return [candidate];
    return candidate.recentlyFailed ? [{ ...candidate, reason: '' }] : [];
  });
  if (!candidates.length) return undefined;
  const { requestedModel, actualModel, matched } = decision;
  return { requestedModel, actualModel, matched, candidates, summary: [] };
}

function requestOf(
  route: RouteItem,
  model: string,
  connById: ReadonlyMap<string, RouteConnection>,
  protocol?: RouteDraftPreview['protocol'],
): RouteDraftPreview {
  // 图标不影响选路，这个接口不接受。
  const { displayIcon: _icon, ...payload } = routePayload(route);
  const id = Number(route.id);
  return {
    model,
    ...(protocol && { protocol }),
    iterations: route.strategy === 'weighted' ? 1 : REQUESTS,
    seed: 1,
    route: {
      ...payload,
      ...(Number.isSafeInteger(id) && id > 0 ? { id } : {}),
      modelPattern: route.modelId || route.name || '',
      // 停用的路由也能先看看启用后怎么分配。
      enabled: true,
      // 合并路由的通道由服务器从来源路由读取。
      channels:
        route.routeMode === 'explicit_group'
          ? []
          : route.channels.map((channel, sortOrder) => ({
              // 编辑期间在服务器上已经没有了的，当作新加的通道。
              id: /^\d+$/.test(channel.id) && connById.has(channel.connId) ? Number(channel.id) : channel.id,
              accountId: channel.accountId,
              tokenId: channel.tokenId,
              oauthRouteUnitId: channel.oauthRouteUnitId,
              sourceModel: channel.sourceModel,
              priority: channel.priority,
              weight: channel.weight,
              enabled: channel.on,
              sortOrder,
            })),
    },
  };
}

function drawnOf(route: RouteItem, basis: Basis, counts?: Record<string, number>): Map<string, number> {
  const shares = new Map<string, number>();
  for (const channel of route.channels) {
    const candidate = candidateOf({ ...route, ...basis }, channel);
    if (!candidate || !channel.on || !candidate.eligible || candidate.avoidedByRecentFailure) continue;
    shares.set(channel.id, counts ? ((counts[channel.id] ?? 0) / REQUESTS) * 100 : candidate.probability);
  }
  if (route.strategy === 'weighted') {
    // 只有分到请求的那一档算过概率。其余档的 0 不代表实际份额。
    const evaluated = route.channels.find(({ id }) => (shares.get(id) ?? 0) > 0);
    for (const { id, priority } of route.channels) {
      if (priority !== evaluated?.priority) shares.delete(id);
    }
  }
  return shares;
}

/** 服务端只在最优先的一档里分。要知道后面的一档会怎么分，就把它前面的都当作停用再问一次。 */
function standbyOf(route: RouteItem): RouteItem[] {
  if (route.strategy !== 'weighted' || route.routeMode === 'explicit_group') return [];
  return buildChannelPriorityBuckets(route.channels)
    .slice(1)
    .filter(({ channels }) => channels.filter(({ on }) => on).length > 1)
    .map(({ priority }) => ({
      ...route,
      channels: route.channels.map((channel) =>
        channel.priority < priority ? { ...channel, on: false } : channel,
      ),
    }));
}

/**
 * 正在编辑的路由会怎么分配请求。只改权重时当场就能算出来，其余改动等服务端重新判断通道资格。
 * 只计算，不会发出请求，也不会保存。
 */
export function useRoutePreview({
  route,
  model,
  protocol,
  connById,
  data,
  settled,
}: {
  route: RouteItem;
  /** 按请求哪个模型来算，还不知道时是空的。 */
  model: string;
  protocol?: RouteDraftPreview['protocol'];
  connById: ReadonlyMap<string, RouteConnection>;
  /** 读到的数据。重新读取以后冷却、余额可能变了，再算一次。 */
  data: unknown;
  /** 等刚拨过的开关保存完，服务器按保存好的状态计算。 */
  settled: () => Promise<unknown>;
}) {
  const request = model && route.channels.length > 0 ? requestOf(route, model, connById, protocol) : null;
  const signature = (weighed: boolean) =>
    request &&
    JSON.stringify([
      {
        ...request,
        route: {
          ...request.route,
          // 名称不影响结果，改名时不用重新计算。
          displayName: undefined,
          channels: weighed ? request.route.channels : request.route.channels.map((item) => ({ ...item, weight: 0 })),
        },
      },
      route.channels.map(({ connId }) => connById.get(connId)?.status),
    ]);
  const key = signature(true);
  const shape = signature(false);
  /** 抽屉开始关上就不用再算了，不等退场播完。 */
  const open = useIsPresent();
  // 列表没有指定协议，匹配规则算的也是所有模型。只有适用的快照才能在打开时先用着。
  const [answer, setAnswer] = useState<Answer>(() => {
    if (!request || protocol) return { ...UNKNOWN, protocol };
    const listed = routeKind(route) !== 'rule' && route.decision?.requestedModel === model ? route.decision : undefined;
    const shares = listed ? drawnOf(route, { decision: listed }) : new Map<string, number>();
    return {
      key, shape, listed, shares,
      rates: route.strategy === 'weighted' ? ratesOf(route.channels, shares) : new Map(),
    };
  });
  if (answer.protocol !== protocol) {
    setAnswer({ ...UNKNOWN, protocol });
  }
  const [attempt, setAttempt] = useState(0);
  /** 备用档的倍率都能反推出来时，后续只改权重就不用再问。 */
  const standbyCache = useRef<{ shape: string | null; data: unknown; rates: Rates } | null>(null);

  useEffect(() => {
    if (!key || !open) return;
    const controller = new AbortController();
    const ask = async () => {
      const cached = standbyCache.current;
      const reuse = cached?.shape === shape && cached.data === data;
      const plans = [route, ...(reuse ? [] : standbyOf(route))];
      try {
        await settled();
        if (controller.signal.aborted) return;
        const results = await Promise.allSettled(
          plans.map((plan) => api.routes.preview(requestOf(plan, model, connById, protocol), { signal: controller.signal })),
        );
        if (controller.signal.aborted) return;
        const [main, ...standby] = results;
        if (main!.status === 'rejected') throw main!.reason;
        const { decision, channelIds, counts } = main!.value;
        const basis = { decision, previewChannelIds: channelIds };
        const weighted = route.strategy === 'weighted';
        const shares = drawnOf(route, basis, weighted ? undefined : counts);
        const rates = weighted ? ratesOf(route.channels, shares) : new Map<string, number>();
        const standbyRates = new Map(reuse ? cached.rates : undefined);
        let reusable = true;
        for (const [index, result] of standby.entries()) {
          // 备用档没算出来时先按权重估计，不影响主档。
          if (result.status !== 'fulfilled') {
            reusable = false;
            continue;
          }
          const extra = drawnOf(plans[index + 1]!, {
            decision: result.value.decision,
            previewChannelIds: result.value.channelIds,
          });
          for (const [id, share] of extra) {
            shares.set(id, share);
            if (share === 0) reusable = false;
          }
          for (const [id, rate] of ratesOf(route.channels, extra)) standbyRates.set(id, rate);
        }
        standbyCache.current = reusable ? { shape, data, rates: standbyRates } : null;
        setAnswer({
          protocol,
          key,
          shape,
          basis,
          shares,
          rates: new Map([...standbyRates, ...rates]),
        });
      } catch (error) {
        if (controller.signal.aborted || isAbortError(error)) return;
        setAnswer((previous) => ({
          ...previous,
          error: { key, reason: error instanceof Error ? error : '操作失败' },
        }));
      }
    };
    const timer = setTimeout(() => void ask(), answer.basis || answer.error ? SETTLE : 0);
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
    // key 里已经有影响结果的全部内容。
  }, [key, data, attempt, settled, open]);

  const { rates, shares, basis, listed } = shape !== null && answer.shape === shape ? answer : UNKNOWN;
  const stale = answer.key !== key;
  const error = answer.error?.key === key ? answer.error.reason : undefined;
  const source = basis?.decision ?? listed;
  const decision = stale ? eligibilityOf(source) : source;
  const previewRoute: RouteItem = { ...route, decision, previewChannelIds: decision && basis?.previewChannelIds };
  return {
    route: previewRoute,
    rates,
    /** 一档里能用的几条通道各分到百分之几。还不知道时是 null。 */
    mixOf: (channels: readonly RouteChannel[]): ReadonlyMap<string, number> | null => {
      if (!shares) return null;
      if (route.strategy === 'round_robin') return new Map(channels.map(({ id }) => [id, 100 / channels.length]));
      if (route.strategy === 'weighted') {
        // 舍入后的 0 只用于展示，不能用它反推权重。未知的通道仍按默认倍率估算。
        if (stale || error || !channels.some(({ id }) => shares.get(id) === 0)) return sharesOf(channels, rates);
        const positive = channels.filter(({ id }) => shares.get(id) !== 0);
        if (!positive.length) return sharesOf(channels, rates);
        const mix = sharesOf(positive, rates);
        return new Map(channels.map(({ id }) => [id, mix.get(id) ?? 0]));
      }
      const total = channels.reduce((sum, { id }) => sum + (shares.get(id) ?? 0), 0);
      return total > 0 ? new Map(channels.map(({ id }) => [id, ((shares.get(id) ?? 0) / total) * 100])) : null;
    },
    /** 草稿的通道资格待重新计算。 */
    guessing: shape !== null && !error && answer.shape !== shape,
    /** 算出来一条能用的都没有。 */
    unavailable:
      !stale && !error && basis?.decision?.candidates.some(({ eligible }) => eligible) === false,
    error,
    retry: () => setAttempt((count) => count + 1),
  };
}
