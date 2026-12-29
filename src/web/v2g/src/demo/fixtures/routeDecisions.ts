import type { RouteDecision } from '../../../../../shared/tokenRouteContract';
import type { ManagedRoute, ManagedRouteChannel, RouteDraftPreview } from '../../../../api';

/** 选路只看这些，编辑到一半的通道也有。 */
type Candidate = Pick<ManagedRouteChannel, 'id' | 'accountId' | 'sourceModel' | 'priority' | 'weight' | 'enabled'> & {
  account: { username: string | null };
  site: { id: number; name: string };
  token: { name: string } | null;
};
type Plan = Pick<ManagedRoute, 'modelPattern' | 'routingStrategy'> & {
  /** 只参考价格。 */
  cheapFirst?: boolean;
  channels: readonly Candidate[];
};

const tierOf = (channel: Candidate) => channel.priority ?? 0;
const weightOf = (channel: Candidate) => channel.weight ?? 10;
/** 各站点价格的得分，越便宜越高。 */
const bargainOf = (channel: Candidate) => [1, 0.45, 1.8, 0.7][channel.site.id % 4];

/**
 * 与服务端的口径一致，余额和成功率都当作一样，价格只在成本优先时才有差别。
 * 按权重时只在最优先的一档里分，权重先加 10，同一个站点的几条通道平分；轮询和稳定优先不看优先级，稳定优先每个站点轮流。
 */
export function routeDecision({ modelPattern, routingStrategy, cheapFirst, channels }: Plan): RouteDecision {
  const usable = channels.filter(channel => channel.enabled);
  const top = Math.min(...usable.map(tierOf));
  const pool = routingStrategy === 'weighted' ? usable.filter(channel => tierOf(channel) === top) : usable;
  const partOf = (channel: Candidate) => {
    if (!pool.includes(channel)) return 0;
    if (routingStrategy === 'round_robin') return 1;
    const sameSite = pool.filter(item => item.site.id === channel.site.id);
    if (routingStrategy === 'stable_first') return channel === sameSite[0] ? 1 : 0;
    return ((weightOf(channel) + 10) * (cheapFirst ? bargainOf(channel) : 1)) / sameSite.length;
  };
  const total = pool.reduce((sum, channel) => sum + partOf(channel), 0);
  const candidates = channels.map(channel => ({
    channelId: channel.id,
    accountId: channel.accountId,
    username: channel.account.username ?? `account-${channel.accountId}`,
    siteName: channel.site.name,
    tokenName: channel.token?.name ?? 'default',
    sourceModel: channel.sourceModel ?? modelPattern,
    priority: tierOf(channel),
    weight: weightOf(channel),
    eligible: channel.enabled === true,
    recentlyFailed: false,
    avoidedByRecentFailure: false,
    probability: total ? Math.round((partOf(channel) / total) * 10_000) / 100 : 0,
    reason: channel.enabled ? '可用' : '通道禁用',
  }));
  const selected = candidates.find(candidate => candidate.probability > 0);
  const selectedLabel = selected && `${selected.username} @ ${selected.siteName} / ${selected.tokenName}`;
  return {
    requestedModel: modelPattern,
    actualModel: modelPattern,
    matched: true,
    selectedChannelId: selected?.channelId,
    selectedLabel,
    summary: selected
      ? [
        {
          weighted: `可用 ${usable.length}，优先级 P${top} 共 ${pool.length} 个渠道`,
          round_robin: `全局轮询：可用 ${usable.length}，忽略优先级`,
          stable_first: `稳定优先：可用 ${usable.length}`,
        }[routingStrategy],
        `最终选择：${selectedLabel}`,
      ]
      : ['没有可用通道（全部被禁用、站点不可用、冷却或令牌不可用）'],
    candidates,
  };
}

/** 按还没有保存的改动选路，只计算，不修改数据。 */
export function previewRoute({ accounts, tokens, routes }: {
  accounts: readonly { id: number; username: string | null; site: Candidate['site'] }[];
  tokens: readonly { id: number; name: string }[];
  routes: readonly ManagedRoute[];
}, draft: RouteDraftPreview, snapshotAt: string) {
  const { route, model, iterations } = draft;
  const saved = routes.find(item => item.id === route.id)?.channels ?? [];
  const channelIds: Record<number, number | string> = {};
  const channels = route.channels.flatMap((channel, index): Candidate[] => {
    const account = accounts.find(item => item.id === channel.accountId);
    if (!account) return [];
    // 还没有保存过的通道用负数编号，和服务端一样。
    const id = saved.some(item => item.id === channel.id) ? Number(channel.id) : -(index + 1);
    channelIds[id] = channel.id;
    return [{
      ...channel,
      id,
      account,
      site: account.site,
      token: tokens.find(token => token.id === channel.tokenId) ?? null,
    }];
  });
  const decision = routeDecision({
    modelPattern: model,
    routingStrategy: route.routingStrategy ?? 'weighted',
    cheapFirst: route.routingPreset === 'cost',
    channels,
  });
  // 分到的次数都是整数，加起来正好是请求的次数。
  const drawn = { share: 0, count: 0 };
  const counts = Object.fromEntries(decision.candidates
    .filter(candidate => candidate.probability > 0)
    .map(candidate => {
      drawn.share += candidate.probability;
      const count = Math.min(iterations, Math.ceil((drawn.share / 100) * iterations)) - drawn.count;
      drawn.count += count;
      return [String(channelIds[candidate.channelId]), count];
    }));
  return { snapshotAt, iterations, counts, decision, channelIds };
}
