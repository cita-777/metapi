import type { RouteDecision } from '../../../../../shared/tokenRouteContract';
import { isExactTokenRouteModelPattern } from '../../../../../shared/tokenRoutePatterns.js';
import type { RoutingPreset, RouteWritePayload } from '../../../../api';
import { createUuid } from '../../../../browser';
import { siteBeside } from '../../../../domain/connectionLabel';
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
  /** 连接的名称，和站点页写的一样。 */
  name: string;
  /** 令牌名，或者 OAuth 路由池的名称。 */
  token?: string | null;
  site: string;
  platform: string;
  status: Status;
  /** 凭据已失效，要先更新凭据才能启用。 */
  expired: boolean;
  latency: number;
  balance: number | null;
  models: string[];
  /** 新建路由时会不会自动加入。令牌停用了、站点停用了就不会。 */
  offered?: boolean;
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
  /** 按草稿算出来的结果里，通道编号对应草稿里的哪一条。 */
  previewChannelIds?: Record<number, string | number>;
};
/** 路由用到的一个连接。启停的是连接，不是某一条通道。 */
export type RouteAccount = {
  id: number;
  name: string;
  status: 'active' | 'expired' | 'disabled';
};
export const ACCOUNT_STATES: Record<RouteAccount['status'], Pick<RouteConnection, 'status' | 'expired'>> = {
  active: { status: 'ok', expired: false },
  expired: { status: 'error', expired: true },
  disabled: { status: 'off', expired: false },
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
    desc: '优先使用近期成功率高的站点，健康站点按优先级轮转',
  },
};

/** 编辑路由时选的分配方式。成本优先也是按权重，只是参考的东西不同。 */
export type RouteMode = Strategy | 'cost';
export const ROUTE_MODES: Record<RouteMode, { label: string; desc: string }> = {
  weighted: STRATEGIES.weighted,
  cost: { label: '成本优先', desc: '按权重分配，只参考价格，越便宜分到越多' },
  round_robin: STRATEGIES.round_robin,
  stable_first: STRATEGIES.stable_first,
};
export const modeOf = ({ strategy, preset }: Pick<RouteItem, 'strategy' | 'preset'>): RouteMode =>
  strategy === 'weighted' && preset === 'cost' ? 'cost' : strategy;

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

/** 通道上写的连接、令牌和模型。来源模型和路由一样时不用再写。 */
export function channelName(
  route: Pick<RouteItem, 'modelId'>,
  { name, token, sourceModel }: Pick<RouteConnection, 'name' | 'token' | 'sourceModel'>,
): string {
  return [name, token?.toLowerCase() !== 'default' && token, sourceModel !== route.modelId && sourceModel]
    .filter(Boolean)
    .join(' ');
}

/** 服务端对这条通道的判断。草稿里的通道还没有正式编号，要先换算。 */
export function candidateOf(route: RouteItem, channel: RouteChannel) {
  return route.decision?.candidates.find(
    (candidate) =>
      String(route.previewChannelIds?.[candidate.channelId] ?? candidate.channelId) === channel.id,
  );
}

/**
 * 服务端不选它的原因。连接和通道都已经启用时，之前算的“账号状态”和“通道禁用”不再作数；
 * 没有别的原因就能用了。
 */
function reasonNow(reason: string): string | null {
  const rest = reason.split('、').filter((part) => part !== '通道禁用' && !part.startsWith('账号状态='));
  return rest.length > 0 ? rest.join('、') : null;
}

/** 服务端还会不会用这个连接。指定了令牌的通道只用令牌调用，会话凭据失效了也照常能用。 */
export function isReachable(
  { tokenId }: Pick<RouteChannel, 'tokenId'>,
  { status, expired }: Pick<RouteConnection, 'status' | 'expired'>,
): boolean {
  return status === 'ok' || (expired && tokenId !== null);
}

/** 一条通道的灯：亮=可用，琥珀=冷却或最近失败，红=要处理，暗=停用。 */
export function channelStatus(
  route: RouteItem,
  channel: RouteChannel,
  connection: Pick<RouteConnection, 'status' | 'expired'> | undefined,
): { state: LampState; status: string } {
  if (!connection) return { state: 'error', status: '连接已移除' };
  const reachable = isReachable(channel, connection);
  if (!reachable && connection.expired) return { state: 'error', status: '凭据已失效' };
  if (!channel.on) return { state: 'off', status: '已停用' };
  if (!reachable) return { state: 'off', status: '连接已停用' };
  const candidate = candidateOf(route, channel);
  const reason = candidate && !candidate.eligible ? reasonNow(candidate.reason) : null;
  if (reason !== null) return { state: 'warn', status: explainReason(reason) };
  return candidate?.recentlyFailed
    ? { state: 'warn', status: '最近失败过' }
    : { state: 'on', status: '可用' };
}

/** 这条通道现在接不接请求。协议后移的通道仍然可用，但不参与这一轮分配。 */
export function isServing(route: RouteItem, channel: RouteChannel, state: LampState): boolean {
  const candidate = candidateOf(route, channel);
  if (candidate?.protocolDisposition) return false;
  if (state !== 'warn') return state === 'on';
  return Boolean(candidate?.eligible && !candidate.avoidedByRecentFailure);
}

/** 同一个连接有几条通道时，名字后面要加上令牌和模型才分得清。 */
export function shortNames(
  route: Pick<RouteItem, 'modelId' | 'channels'>,
  connectionOf: (channel: RouteChannel) => RouteConnection | undefined,
): Map<string, string> {
  const connections = route.channels.map((channel) => [channel.id, connectionOf(channel)] as const);
  const used = new Map<string, number>();
  for (const [, connection] of connections)
    if (connection) used.set(connection.name, (used.get(connection.name) ?? 0) + 1);
  return new Map(
    connections.map(([id, connection]) => [
      id,
      !connection ? '' : used.get(connection.name) === 1 ? connection.name : channelName(route, connection),
    ]),
  );
}

/** 一条通道分到了多少请求。 */
export interface SplitPart {
  id: string;
  /** 连接名。同一个连接有几条通道时才加上令牌和模型。 */
  name: string;
  /** 令牌、模型和站点，详情里写。 */
  more: string;
  tier: number;
  weight: number;
  state: LampState;
  status: string;
  /** 分到百分之几。备用的和暂时用不上的是 0。 */
  share: number;
  /** 写出来的百分比，见 wholePercents。 */
  percent: number;
}

/**
 * 这条路由现在把请求分给了谁，顺序和编辑器里的一样。
 * 轮询是平分；其余按服务端算出的比例，刚拨过开关、还没有新的结果时按剩下的通道重新摊。
 */
export function splitOf(
  route: RouteItem,
  connById: ReadonlyMap<string, RouteConnection>,
): SplitPart[] {
  const tiers = buildChannelPriorityBuckets(route.channels);
  const used = new Map<string, number>();
  for (const { connId } of route.channels) {
    const name = connById.get(connId)?.name;
    if (name !== undefined) used.set(name, (used.get(name) ?? 0) + 1);
  }
  const parts = tiers.flatMap(({ displayTier, channels }) =>
    channels.map((channel) => {
      const connection = connById.get(channel.connId);
      const candidate = candidateOf(route, channel);
      const full = connection ? channelName(route, connection) : '';
      const name = connection && used.get(connection.name) === 1 ? connection.name : full;
      return {
        id: channel.id,
        name,
        more: connection ? [full.slice(name.length).trim(), siteBeside(connection.name, connection.site)].filter(Boolean).join(' ') : '',
        tier: displayTier,
        weight: channel.weight,
        ...channelStatus(route, channel, connection),
        probability: candidate?.probability ?? 0,
        avoided: candidate?.avoidedByRecentFailure ?? false,
      };
    }),
  );
  const usable = parts.filter(({ state, avoided }) => (state === 'on' || state === 'warn') && !avoided);
  const partOf = (part: (typeof parts)[number]) =>
    !usable.includes(part) ? 0 : route.strategy === 'round_robin' ? Number(part.state === 'on') : part.probability;
  let total = usable.reduce((sum, part) => sum + partOf(part), 0);
  // 原来分到请求的通道刚被停掉：先按剩下最优先的一档的权重摊。
  const top = Math.min(...usable.filter(({ state }) => state === 'on').map(({ tier }) => tier));
  const guess = total === 0;
  const weightOf = (part: (typeof parts)[number]) =>
    part.state === 'on' && (part.tier === top || route.strategy !== 'weighted') ? part.weight + 10 : 0;
  if (guess) total = usable.reduce((sum, part) => sum + weightOf(part), 0);
  const shares = new Map(
    parts.map((part) => {
      const share = guess ? (usable.includes(part) ? weightOf(part) : 0) : partOf(part);
      return [part.id, total > 0 ? (share / total) * 100 : 0];
    }),
  );
  const percents = wholePercents(shares);
  return parts.map(({ probability: _, avoided: __, ...part }) => ({
    ...part,
    share: shares.get(part.id)!,
    percent: percents.get(part.id)!,
  }));
}

/**
 * 写出来的百分比取整数，加起来正好是 100；不到 1 的保持原样，写成“<1%”。
 * 零头从大到小补齐，相同时按通道顺序分。
 * `typed` 是刚填的数字，差不到 1 就照着写，零头算在别的通道上。
 */
export function wholePercents(
  shares: ReadonlyMap<string, number>,
  typed?: ReadonlyMap<string, number>,
): Map<string, number> {
  const percents = new Map<string, number>();
  const rest: { id: string; fraction: number }[] = [];
  for (const [id, share] of shares) {
    const wanted = typed?.get(id);
    if (wanted !== undefined && Math.abs(share - wanted) < 1) {
      percents.set(id, wanted);
    } else if (share < 1) {
      percents.set(id, share);
    } else {
      const whole = Math.floor(share);
      percents.set(id, whole);
      rest.push({ id, fraction: share - whole });
    }
  }
  let missing = Math.round(sum([...shares.values()])) - sum([...percents.values()]);
  for (const { id } of rest.sort((a, b) => b.fraction - a.fraction)) {
    if (!missing) break;
    const extra = Math.min(1, missing);
    percents.set(id, percents.get(id)! + extra);
    missing -= extra;
  }
  return percents;
}

const sum = (values: readonly number[]) => values.reduce((total, value) => total + value, 0);

/** 用一两个字说明为什么没有分到请求，写在连接名前面。 */
export function idleWord({ state, status }: Pick<SplitPart, 'state' | 'status'>): string {
  if (state === 'on') return '备用';
  if (state === 'off') return '停用';
  if (status.includes('冷却')) return '冷却';
  if (status.includes('失效')) return '失效';
  return status.includes('失败') ? '刚失败' : '不可用';
}

/** 比例写成整数百分比，有一点但不到 1% 的单独写。 */
export const percentOf = (share: number): string =>
  share > 0 && share < 1 ? '<1%' : `${Math.round(share)}%`;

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
export function buildDraftNewRoute(prefillModel: string, preset: RoutingPreset = 'balanced'): RouteItem {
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
/** 现在能用的通道。刚启用的路由还没有选路结果，先按通道和连接的状态算，不闪出“没有可用通道”。 */
export function eligibleChannels(
  route: RouteItem,
  connById: ReadonlyMap<string, RouteConnection>,
): RouteChannel[] {
  if (!route.enabled) return [];
  const decided = Boolean(route.decision?.candidates.length);
  return route.channels.filter((channel) => {
    const connection = connById.get(channel.connId);
    if (!decided) return channelStatus(route, channel, connection).state === 'on';
    const candidate = candidateOf(route, channel);
    return Boolean(
      candidate &&
        (candidate.eligible ||
          (channel.on && connection && isReachable(channel, connection) && reasonNow(candidate.reason) === null)),
    );
  });
}

/** 一条路由能不能用，有几条通道能用。 */
export interface Standing {
  eligibleCount: number;
  availability: 'ready' | 'blocked' | 'disabled';
}

/** 不传 connById 时只看读到它那一刻服务端的判断，用于排序和归类时还原拨动之前的样子。 */
export function standingOf(
  route: RouteItem,
  connById?: ReadonlyMap<string, RouteConnection>,
): Standing {
  if (route.enabled === false) return { eligibleCount: 0, availability: 'disabled' };
  const candidates = route.decision?.candidates ?? [];
  const eligibleCount = connById
    ? eligibleChannels(route, connById).length
    : candidates.length > 0
      ? candidates.filter(({ eligible }) => eligible).length
      : route.channels.filter(({ on }) => on).length;
  return { eligibleCount, availability: eligibleCount > 0 ? 'ready' : 'blocked' };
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
