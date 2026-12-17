import type { RouteDecision } from '../../../../../shared/tokenRouteContract';
import type { RoutingPreset, RouteWritePayload } from '../../../../api';
import type { Status } from '@/types';
export { STATUS_META } from '@/types';
export { brandKeyOf, buildBrandFacets, siteColor } from '@/lib/modelPresentation';
export type Strategy = 'weighted' | 'round_robin' | 'stable_first';
export type RouteChannel = {
  id: string;
  connId: string;
  accountId: number;
  tokenId: number | null;
  oauthRouteUnitId: number | null;
  sourceModel: string | null;
  weight: number;
  priority: number;
  sortOrder: number;
  on: boolean;
};
export type RouteConnection = {
  id: string;
  accountId: number;
  tokenId: number | null;
  sourceModel: string | null;
  name: string;
  site: string;
  platform: string;
  status: Status;
  latency: number;
  balance: number | null;
  models: string[];
};
export type RouteItem = {
  id: string;
  modelId: string;
  name?: string;
  enabled?: boolean;
  strategy: Strategy;
  preset?: RoutingPreset;
  routeMode: 'pattern' | 'explicit_group';
  modelMapping: string | null;
  sourceRouteIds: number[];
  channels: RouteChannel[];
  matchedModelIds: string[];
  decision?: RouteDecision;
  previewChannelIds?: Record<number, string | number>;
};
/** 路由列表表头与数据行共用的响应式列模板，预留足够宽度容纳中英文策略与状态徽标。 */
export const ROUTE_LIST_GRID_COLS =
  'grid-cols-[2.25rem_minmax(0,1fr)_auto] lg:grid-cols-[2.25rem_minmax(0,1.8fr)_7.5rem_8.5rem_7rem_4.25rem_4.5rem]';

export const STRATEGIES: Record<Strategy, { label: string; short: string; desc: string }> = {
  weighted: {
    label: '权重随机',
    short: '权重',
    desc: '结合通道权重、价格、余额、使用量、健康和负载，在可用优先级中选择。',
  },
  round_robin: {
    label: '轮询',
    short: '轮询',
    desc: '按运行时使用顺序轮询可用通道；展示排序不改变运行时轮转。',
  },
  stable_first: {
    label: '稳定优先',
    short: '稳定',
    desc: '复用运行时健康与观察池策略，在可用通道间选择。',
  },
};
export function buildDraftNewRoute(
  prefillModel: string,
  _connections: readonly unknown[] = [],
  preset: RoutingPreset = 'balanced',
): RouteItem {
  return {
    id: crypto.randomUUID(),
    modelId: prefillModel,
    name: '',
    enabled: true,
    strategy: preset === 'stable' ? 'stable_first' : 'weighted',
    preset,
    routeMode: 'pattern',
    modelMapping: null,
    sourceRouteIds: [],
    channels: [],
    matchedModelIds: [],
  };
}
export function routeMatchesModel(route: RouteItem, modelId: string): boolean {
  return route.matchedModelIds.includes(modelId);
}
export function eligibleChannels(
  route: RouteItem,
  _connections: readonly unknown[] = [],
): RouteChannel[] {
  if (!route.enabled) return [];
  return route.channels.filter((channel) =>
    route.decision?.candidates.some(
      (candidate) =>
        String(route.previewChannelIds?.[candidate.channelId] ?? candidate.channelId) ===
          channel.id && candidate.eligible,
    ),
  );
}
export function routeAvailabilityOf(
  route: RouteItem,
  connections: readonly unknown[] = [],
): 'ready' | 'blocked' | 'disabled' {
  if (!route.enabled) return 'disabled';
  return eligibleChannels(route, connections).length ? 'ready' : 'blocked';
}
export function channelDisplayShare(
  route: RouteItem,
  channel: RouteChannel,
  _connections: readonly unknown[] = [],
) {
  const decision = route.decision?.candidates.find(
    (candidate) =>
      String(route.previewChannelIds?.[candidate.channelId] ?? candidate.channelId) === channel.id,
  );
  return {
    pct: decision?.probability ?? 0,
    inActiveTier: decision?.eligible === true && decision.probability > 0,
  };
}
export function routePayload(route: RouteItem): RouteWritePayload {
  return {
    modelPattern: route.modelId.trim(),
    displayName: route.name?.trim() || null,
    routeMode: route.routeMode,
    sourceRouteIds: route.sourceRouteIds,
    modelMapping: route.modelMapping,
    enabled: route.enabled !== false,
    routingStrategy: route.strategy,
    ...(route.preset ? { routingPreset: route.preset } : {}),
  };
}
export function validateRoute(
  route: RouteItem,
  _connections: readonly unknown[] = [],
): string | null {
  if (!route.modelId.trim() && route.routeMode !== 'explicit_group')
    return '请输入模型或匹配规则。';
  if (route.routeMode === 'explicit_group' && (!route.name?.trim() || !route.sourceRouteIds.length))
    return '显式群组需要对外模型名和来源路由。';
  return null;
}
export type SimulationResult = {
  runs: number;
  eligible: RouteChannel[];
  counts: Record<string, number>;
  lastPickedConnId: string | null;
  decision: RouteDecision;
  snapshotAt: string;
};
export function downloadJson(filename: string, payload: unknown): void {
  const url = URL.createObjectURL(
    new Blob(
      [
        JSON.stringify(
          { format: 'metapi-v2-export', exportedAt: new Date().toISOString(), data: payload },
          null,
          2,
        ),
      ],
      { type: 'application/json' },
    ),
  );
  const link = document.createElement('a');
  link.href = url;
  link.download = `${filename}.json`;
  link.click();
  URL.revokeObjectURL(url);
}

export interface ChannelPriorityBucket {
  priority: number;
  displayTier: number;
  channels: RouteChannel[];
}

export type ChannelDropTarget =
  | { kind: 'channel'; connId: string; position: 'before' | 'after' }
  | { kind: 'new_tier'; insertAtBucketIndex: number };

/** 按优先级 P 升序分桶并保持同档位内通道先后顺序（对应 v1.4 优先级轨道模型） */
export function buildChannelPriorityBuckets(channels: RouteChannel[]): ChannelPriorityBucket[] {
  const grouped = new Map<number, RouteChannel[]>();
  for (const ch of channels) {
    const p = Number.isFinite(ch.priority) ? (ch.priority ?? 0) : 0;
    let list = grouped.get(p);
    if (!list) {
      list = [];
      grouped.set(p, list);
    }
    list.push(ch);
  }
  return [...grouped.entries()]
    .sort((a, b) => a[0] - b[0])
    .map(([priority, bucketChannels], displayTier) => ({
      priority,
      displayTier,
      channels: bucketChannels,
    }));
}

function renormalizePriorityBuckets(buckets: RouteChannel[][]): RouteChannel[] {
  const nonEmpty = buckets.filter((bucket) => bucket.length > 0);
  const result: RouteChannel[] = [];
  nonEmpty.forEach((bucket, tier) => {
    for (const ch of bucket) {
      result.push({ ...ch, priority: tier });
    }
  });
  return result;
}

/** 将某条通道拖拽到目标通道（同档调序 / 跨档合并）或「放到新档位」，并自动紧凑重排 P0, P1, P2… */
export function applyChannelPriorityDrop(
  channels: RouteChannel[],
  activeConnId: string,
  target: ChannelDropTarget,
  options: { tierMode?: boolean } = {},
): RouteChannel[] {
  const tierMode = options.tierMode !== false;
  if (channels.length <= 1) return channels;

  if (!tierMode) {
    if (target.kind !== 'channel' || target.connId === activeConnId) {
      return channels;
    }
    const fromIdx = channels.findIndex((c) => c.connId === activeConnId);
    if (fromIdx < 0) return channels;
    const next = [...channels];
    const [moved] = next.splice(fromIdx, 1);
    if (!moved) return channels;
    const overIdx = next.findIndex((c) => c.connId === target.connId);
    if (overIdx < 0) return channels;
    const insertAt = target.position === 'before' ? overIdx : overIdx + 1;
    next.splice(insertAt, 0, moved);
    return next;
  }

  const buckets = buildChannelPriorityBuckets(channels).map((b) => [...b.channels]);

  let activeChannel: RouteChannel | null = null;
  for (const bucket of buckets) {
    const idx = bucket.findIndex((c) => c.connId === activeConnId);
    if (idx >= 0) {
      [activeChannel] = bucket.splice(idx, 1);
      break;
    }
  }
  if (!activeChannel) return channels;

  if (target.kind === 'new_tier') {
    const clamped = Math.max(0, Math.min(target.insertAtBucketIndex, buckets.length));
    buckets.splice(clamped, 0, [activeChannel]);
    return renormalizePriorityBuckets(buckets);
  }

  if (target.connId === activeConnId) return channels;
  for (const bucket of buckets) {
    const overIdx = bucket.findIndex((c) => c.connId === target.connId);
    if (overIdx >= 0) {
      const insertAt = target.position === 'before' ? overIdx : overIdx + 1;
      bucket.splice(insertAt, 0, activeChannel);
      return renormalizePriorityBuckets(buckets);
    }
  }

  return channels;
}

/** 键盘微调：按当前展示顺序将通道上移/下移一位（跨档位时并入目标档位） */
export function moveChannelByStep(
  channels: RouteChannel[],
  connId: string,
  direction: 'up' | 'down',
  options: { tierMode?: boolean } = {},
): RouteChannel[] {
  const tierMode = options.tierMode !== false;
  const ordered = tierMode
    ? buildChannelPriorityBuckets(channels).flatMap((b) => b.channels)
    : channels;
  const idx = ordered.findIndex((c) => c.connId === connId);
  if (idx < 0) return channels;
  const neighborIdx = direction === 'up' ? idx - 1 : idx + 1;
  if (neighborIdx < 0 || neighborIdx >= ordered.length) return channels;
  const neighbor = ordered[neighborIdx];
  if (!neighbor) return channels;
  return applyChannelPriorityDrop(
    channels,
    connId,
    {
      kind: 'channel',
      connId: neighbor.connId,
      position: direction === 'up' ? 'before' : 'after',
    },
    { tierMode },
  );
}
