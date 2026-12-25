import type { RouteDecision } from '../../../../../shared/tokenRouteContract';
import { isExactTokenRouteModelPattern } from '../../../../../shared/tokenRoutePatterns.js';
import type { RoutingPreset, RouteWritePayload } from '../../../../api';
import { createUuid } from '../../../../browser';
import type { LampState } from '@/components/shared/Lamps';
import type { Status } from '@/types';
export { STATUS_META } from '@/types';
export { brandKeyOf, buildBrandFacets } from '@/lib/modelPresentation';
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
  /** 凭据已失效，要先更新凭据才能启用。 */
  expired: boolean;
  latency: number;
  balance: number | null;
  models: string[];
  /** 已保存的通道才有。 */
  record?: ChannelRecord;
};
/** 服务端记下的一条通道的运行情况。 */
export type ChannelRecord = {
  /** 通道所在的路由。合并路由里的通道属于来源路由。 */
  routeId: number;
  siteId: number;
  success: number;
  failed: number;
  cost: number;
  lastUsedAt: string | null;
  consecutiveFails: number;
  cooldownUntil: string | null;
  /** 手动调整过，重新生成路由时保留。 */
  manual: boolean;
  /** OAuth 路由池：几个账号合成一条通道。 */
  pool: { name: string; members: string[] } | null;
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
  /** 自定义图标，没有设置时按模型名识别。 */
  displayIcon?: string | null;
  /** 所有通道累计处理的请求数。 */
  requestCount?: number;
  decision?: RouteDecision;
  previewChannelIds?: Record<number, string | number>;
};
export const STRATEGIES: Record<Strategy, { label: string; desc: string }> = {
  weighted: {
    label: '权重随机',
    desc: '按权重分配，也参考价格、余额和健康状况',
  },
  round_robin: {
    label: '轮询',
    desc: '依次使用每条通道，不看优先级',
  },
  stable_first: {
    label: '稳定优先',
    desc: '优先使用近期成功率高的站点',
  },
};

export type RouteKind = 'model' | 'rule' | 'group';
export const ROUTE_KINDS: Record<RouteKind, string> = {
  model: '指定模型',
  rule: '匹配规则',
  group: '合并路由',
};
export function routeKind(route: Pick<RouteItem, 'routeMode' | 'modelId'>): RouteKind {
  if (route.routeMode === 'explicit_group') return 'group';
  return isExactTokenRouteModelPattern(route.modelId) ? 'model' : 'rule';
}

/** 通道上写的连接名。来源模型和路由一样时不用再写。 */
export function channelName(
  route: Pick<RouteItem, 'modelId'>,
  connection: Pick<RouteConnection, 'name' | 'sourceModel'>,
): string {
  const { name, sourceModel } = connection;
  return sourceModel && sourceModel !== route.modelId ? `${name} ${sourceModel}` : name;
}

/** 服务端对这条通道的判断。草稿里的通道还没有正式编号，要先换算。 */
export function candidateOf(route: RouteItem, channel: RouteChannel) {
  return route.decision?.candidates.find(
    (candidate) =>
      String(route.previewChannelIds?.[candidate.channelId] ?? candidate.channelId) === channel.id,
  );
}

/** 一条通道的灯：亮=可用，琥珀=冷却或最近失败，红=要处理，暗=停用。 */
export function channelStatus(
  route: RouteItem,
  channel: RouteChannel,
  connection: Pick<RouteConnection, 'status' | 'expired'> | undefined,
): { state: LampState; status: string } {
  if (!connection) return { state: 'error', status: '连接已移除' };
  if (connection.expired) return { state: 'error', status: '凭据已失效' };
  if (!channel.on) return { state: 'off', status: '已停用' };
  if (connection.status !== 'ok') return { state: 'off', status: '连接已停用' };
  const candidate = candidateOf(route, channel);
  if (!candidate) return { state: 'on', status: '可用' };
  if (!candidate.eligible) return { state: 'warn', status: explainReason(candidate.reason) };
  return candidate.recentlyFailed
    ? { state: 'warn', status: '最近失败过' }
    : { state: 'on', status: '可用' };
}

/** 有通道在冷却或因为失败被避开，清除后可以马上重新使用。 */
export function hasCooldown(
  route: RouteItem,
  connById: ReadonlyMap<string, RouteConnection>,
  now = Date.now(),
): boolean {
  return (
    Boolean(
      route.decision?.candidates.some(
        (candidate) =>
          candidate.recentlyFailed || candidate.avoidedByRecentFailure || candidate.reason.includes('冷却'),
      ),
    ) ||
    route.channels.some((channel) => {
      const record = connById.get(channel.connId)?.record;
      return Boolean(record?.cooldownUntil && Date.parse(record.cooldownUntil) > now);
    })
  );
}

/** 列表里用一句话说明通道是否可用。 */
export function channelSummary(total: number, eligible: number, enabled: boolean): string {
  if (!enabled || eligible === total) return `${total} 条通道`;
  return eligible === 0 ? '没有可用通道' : `${eligible} / ${total} 条通道可用`;
}

/** 服务端给出的部分原因带有内部状态值，换成管理端的说法。 */
export function explainReason(reason: string): string {
  return reason
    .replace('账号状态=expired', '凭据已失效')
    .replace(/账号状态=[^、]*/, '连接已停用')
    .replace(/站点状态=[^、]*/, '站点已停用')
    .replace(/来源模型不匹配=[^、]*/, '模型不匹配')
    .replace('通道禁用', '通道已停用')
    // 服务端用 P0 表示轮到第几个，和优先级的 P0 不是一回事。
    .replace(/轮询顺位=P(\d+)/, (_, position: string) => `轮到第 ${Number(position) + 1} 位`);
}
export function buildDraftNewRoute(
  prefillModel: string,
  _connections: readonly unknown[] = [],
  preset: RoutingPreset = 'balanced',
): RouteItem {
  return {
    id: createUuid(),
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
  return route.channels.filter((channel) => candidateOf(route, channel)?.eligible);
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
  const decision = candidateOf(route, channel);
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
    ...(route.displayIcon === undefined ? {} : { displayIcon: route.displayIcon }),
    enabled: route.enabled !== false,
    routingStrategy: route.strategy,
    ...(route.preset ? { routingPreset: route.preset } : {}),
  };
}
/** 保存前要补的内容，以及在哪一项里补。 */
export type RouteIssue = { field: 'model' | 'name' | 'sources'; message: string };

export function validateRoute(route: RouteItem): RouteIssue | null {
  if (route.routeMode !== 'explicit_group')
    // 选了正则但没有填写时只有前缀。
    return route.modelId.trim().replace(/^re:/i, '').trim()
      ? null
      : { field: 'model', message: '请选择模型，或填写匹配规则' };
  if (!route.name?.trim()) return { field: 'name', message: '请填写对外模型名' };
  if (!route.sourceRouteIds.length) return { field: 'sources', message: '请至少勾选一条要合并的路由' };
  return null;
}
export type SimulationResult = {
  runs: number;
  eligible: RouteChannel[];
  counts: Record<string, number>;
  decision: RouteDecision;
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
): RouteChannel[] {
  if (channels.length <= 1) return channels;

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

/** 把通道放进第几档；档位超出现有数量时在最后新建一档。 */
export function moveChannelToTier(
  channels: RouteChannel[],
  connId: string,
  tier: number,
): RouteChannel[] {
  const buckets = buildChannelPriorityBuckets(channels).map((bucket) => bucket.channels);
  const from = buckets.findIndex((bucket) => bucket.some((item) => item.connId === connId));
  const moved = buckets[from]?.find((item) => item.connId === connId);
  if (!moved || from === tier) return channels;
  const next = buckets.map((bucket) => bucket.filter((item) => item !== moved));
  if (tier < next.length) next[tier]!.push(moved);
  else next.push([moved]);
  return renormalizePriorityBuckets(next);
}

/** 键盘微调：按当前展示顺序将通道上移/下移一位（跨档位时并入目标档位） */
export function moveChannelByStep(
  channels: RouteChannel[],
  connId: string,
  direction: 'up' | 'down',
): RouteChannel[] {
  const ordered = buildChannelPriorityBuckets(channels).flatMap((b) => b.channels);
  const idx = ordered.findIndex((c) => c.connId === connId);
  if (idx < 0) return channels;
  const neighborIdx = direction === 'up' ? idx - 1 : idx + 1;
  if (neighborIdx < 0 || neighborIdx >= ordered.length) return channels;
  const neighbor = ordered[neighborIdx];
  if (!neighbor) return channels;
  return applyChannelPriorityDrop(channels, connId, {
    kind: 'channel',
    connId: neighbor.connId,
    position: direction === 'up' ? 'before' : 'after',
  });
}
