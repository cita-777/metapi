import { useMemo } from 'react';
import {
  api,
  type ApiRequestOptions,
  type ManagedRoute,
  type ManagedRouteChannel,
  type MarketplaceModel,
} from '../../../../api';
import { useI18n } from '../../../../i18n';
import type { RouteDecision } from '../../../../../shared/tokenRouteContract';
import { useDomainResource } from '@/app/domainResources';
import { useSwitches } from '@/components/shared/useSwitches';
import { resolveBrand } from '@/lib/modelPresentation';
import type { Model } from '@/types';
import { connectionNamer, readConnections, type ConnectionNamer } from '../management/connectionNames';
import { BATCH_LIMIT, commandResult, savedResourceId } from '../management/resourceQueries';
import { connectionSwitch } from '../management/useConnectionSwitches';
import {
  ACCOUNT_STATES,
  routePayload,
  type ChannelRecord,
  type RouteAccount,
  type RouteItem,
  type RouteChannel,
  type RouteConnection,
} from './routePresentation';

function channelRecord(channel: ManagedRouteChannel, nameOf: ConnectionNamer): ChannelRecord {
  return {
    routeId: channel.routeId,
    siteId: channel.site.id,
    success: channel.successCount ?? 0,
    failed: channel.failCount ?? 0,
    cost: channel.totalCost ?? 0,
    lastUsedAt: channel.lastUsedAt,
    consecutiveFails: channel.consecutiveFailCount,
    cooldownUntil: channel.cooldownUntil,
    manual: channel.manualOverride === true,
    pool: channel.routeUnit && {
      name: channel.routeUnit.name,
      members: channel.routeUnit.members.map((member) => nameOf(member.accountId, member.username)),
    },
  };
}

function channelView(channel: ManagedRouteChannel): RouteChannel {
  return {
    id: String(channel.id),
    connId: `channel:${channel.id}`,
    accountId: channel.accountId,
    tokenId: channel.tokenId,
    oauthRouteUnitId: channel.oauthRouteUnitId,
    sourceModel: channel.sourceModel,
    weight: channel.weight ?? 10,
    priority: channel.priority ?? 0,
    sortOrder: channel.sortOrder,
    on: channel.enabled === true,
  };
}

export function projectRoutesResources(
  data: {
    routes: ManagedRoute[];
    decisions: Record<string, RouteDecision>;
    models: MarketplaceModel[];
  } | null,
  nameOf: ConnectionNamer,
) {
  const models = data?.models ?? [];
  const accounts = new Map<number, RouteAccount>();
  const accountOf = (id: number, username: string | null, status: string | null | undefined) => {
    const account = accounts.get(id) ?? {
      id,
      name: nameOf(id, username),
      status: status === 'active' || status === 'expired' ? status : 'disabled',
    };
    accounts.set(id, account);
    return { accountId: id, name: account.name, ...ACCOUNT_STATES[account.status] };
  };
  const connections = new Map<string, RouteConnection>();
  for (const model of models) {
    for (const account of model.accounts) {
      const credentials = account.tokens.length
        ? account.tokens
        : [{ id: null, name: null }];
      for (const token of credentials) {
        const id = `candidate:${account.id}:${token.id ?? 'direct'}:${model.name}`;
        connections.set(id, {
          id,
          ...accountOf(account.id, account.username, account.status),
          tokenId: token.id,
          sourceModel: model.name,
          token: token.name,
          site: account.site,
          platform: account.platform ?? '',
          latency: account.latency ?? 0,
          balance: account.balance,
          models: [model.name],
        });
      }
    }
  }
  const routes: RouteItem[] = (data?.routes ?? []).map((route) => {
    for (const channel of route.channels) {
      const id = `channel:${channel.id}`;
      connections.set(id, {
        id,
        ...accountOf(channel.accountId, channel.account.username, channel.account.status),
        tokenId: channel.tokenId,
        sourceModel: channel.sourceModel,
        token: channel.routeUnit?.name ?? channel.token?.name,
        site: channel.site.name,
        platform: channel.site.platform,
        latency: channel.successCount
          ? Math.round((channel.totalLatencyMs ?? 0) / channel.successCount)
          : 0,
        balance: channel.account.balance,
        models: channel.sourceModel ? [channel.sourceModel] : [],
        record: channelRecord(channel, nameOf),
      });
    }
    return {
      id: String(route.id),
      modelId: route.modelPattern,
      name: route.displayName ?? undefined,
      enabled: route.enabled === true,
      strategy: route.routingStrategy,
      preset: route.routingConfig ? 'cost' : undefined,
      routeMode: route.routeMode,
      modelMapping: route.modelMapping,
      sourceRouteIds: route.sourceRouteIds,
      channels: route.channels.map(channelView),
      displayIcon: route.displayIcon,
      requestCount: route.channels.reduce(
        (sum, channel) => sum + (channel.successCount ?? 0) + (channel.failCount ?? 0),
        0,
      ),
      decision: data?.decisions[String(route.id)],
      matchedModelIds: models
        .filter((model) => model.routeIds?.includes(route.id))
        .map((model) => model.name),
    };
  });
  return {
    routes,
    accounts: [...accounts.values()],
    connById: connections as ReadonlyMap<string, RouteConnection>,
    modelById: new Map(
      models.map((model): [string, Model] => [
        model.name,
        {
          id: model.name,
          name: model.name,
          provider: resolveBrand(model.name)?.name ?? '其他',
          input: null,
          output: null,
          ctx: '',
          tags: model.tags,
        },
      ]),
    ),
  };
}

/** 档内顺序没变时沿用原来的序号，不牵动其他通道。 */
function changedOrder(ordered: { actual: ManagedRouteChannel; priority: number }[]) {
  const tiers = new Map<number, typeof ordered>();
  for (const item of ordered) tiers.set(item.priority, [...(tiers.get(item.priority) ?? []), item]);
  return [...tiers.values()].flatMap((tier) => {
    const kept = tier.every(({ actual }, index) => {
      const previous = tier[index - 1];
      return !previous || previous.actual.sortOrder < actual.sortOrder
        || (previous.actual.sortOrder === actual.sortOrder && previous.actual.id < actual.id);
    });
    return tier.flatMap(({ actual, priority }, index) => {
      const sortOrder = kept ? actual.sortOrder : index;
      return priority === (actual.priority ?? 0) && sortOrder === actual.sortOrder
        ? []
        : [{ id: actual.id, priority, sortOrder }];
    });
  });
}

function sameChannelIdentity(item: ManagedRouteChannel | RouteChannel, channel: RouteChannel) {
  return (
    item.accountId === channel.accountId &&
    item.tokenId === channel.tokenId &&
    item.oauthRouteUnitId === channel.oauthRouteUnitId &&
    item.sourceModel === channel.sourceModel
  );
}

function matchesRemovedChannel(item: ManagedRouteChannel, removed: RouteChannel, kept?: RouteChannel) {
  if (String(item.id) === removed.id) return true;
  // 重试时原编号可能已换好令牌，不能把它算进另一条同令牌通道的删除候选。
  if (kept && String(item.id) === kept.id && sameChannelIdentity(item, kept)) return false;
  return sameChannelIdentity(item, removed);
}

const channelConflict = '无法确认通道变更，请重新读取并核对';
const unconfirmed = '无法确认通道已移除，请重新读取并核对';

function matchDraftChannels(routeId: number, original: RouteChannel[], draft: RouteChannel[], current: ManagedRouteChannel[]) {
  // 换令牌时草稿编号没变，但服务端重新匹配后，新旧令牌可能各有一条通道。
  const previous = new Map(original.map((channel) => [channel.id, channel]));
  const claimed = new Map<number, RouteChannel>();
  const matched = draft.map((channel) => {
    const before = previous.get(channel.id);
    if (before && sameChannelIdentity(before, channel)) previous.delete(channel.id);
    const byId = current.find((item) => String(item.id) === channel.id);
    const candidates = byId ? [byId] : current.filter((item) => sameChannelIdentity(item, channel));
    const [actual] = candidates;
    if (actual) {
      if (
        candidates.length > 1 || actual.routeId !== routeId || claimed.has(actual.id) ||
        (!sameChannelIdentity(actual, channel) && (!before || !sameChannelIdentity(actual, before)))
      ) throw new Error(channelConflict);
      claimed.set(actual.id, channel);
    }
    return { channel, actual };
  });

  // 只移除明确删掉或换过令牌的旧来源。换号后只能删除唯一的自动通道。
  const removed = [...previous.values()];
  const targets = new Set<number>();
  for (const channel of removed) {
    const matches = current.filter((item) => matchesRemovedChannel(item, channel, claimed.get(item.id)));
    if (matches.length > 1) throw new Error(unconfirmed);
    const [actual] = matches;
    if (!actual || claimed.has(actual.id)) continue;
    if (
      actual.routeId !== routeId ||
      !sameChannelIdentity(actual, channel) ||
      (String(actual.id) !== channel.id && actual.manualOverride !== false)
    ) throw new Error(unconfirmed);
    targets.add(actual.id);
  }
  for (const item of current) {
    if (claimed.has(item.id) || targets.has(item.id)) continue;
    if (draft.some((channel) => sameChannelIdentity(item, channel))) throw new Error(channelConflict);
  }
  return { matched, removed, targets };
}

export async function persistRouteDraft(
  draft: RouteItem,
  signal: AbortSignal,
  original: RouteItem | null,
): Promise<number> {
  const payload = routePayload(draft);
  // 新建时由服务端匹配通道或写入来源路由，拿到有效 ID 就已完成创建。
  if (!original) return savedResourceId(await api.addRoute(payload, { signal }));

  const id = Number(original.id);
  commandResult(await api.updateRoute(id, payload, { signal }));
  // 只改路由属性时服务端也可能重新匹配通道，不能用打开时的旧名单覆盖。
  if (draft.routeMode === 'explicit_group' || JSON.stringify(draft.channels) === JSON.stringify(original.channels)) return id;
  try {
    const current = await api.getManagementRouteChannels(id, { signal });
    const { matched, removed, targets } = matchDraftChannels(id, original.channels, draft.channels, current);
    const retained = new Map<number, RouteChannel>();
    for (const { channel, actual } of matched) {
      if (actual) {
        // 提交过的通道会被记成手动设置，之后不再跟着连接自动增减，所以只提交改过的内容。
        const stored = channelView(actual);
        const changes = {
          ...(channel.tokenId !== stored.tokenId && { tokenId: channel.tokenId }),
          ...(channel.weight !== stored.weight && { weight: channel.weight }),
          ...(channel.on !== stored.on && { enabled: channel.on }),
        };
        if (Object.keys(changes).length > 0) commandResult(await api.updateChannel(actual.id, changes, { signal }));
        retained.set(actual.id, channel);
        continue;
      }
      if (channel.oauthRouteUnitId) throw new Error('OAuth 路由池已变化，请回读后重试');
      const created = await api.addChannel(
        id,
        {
          accountId: channel.accountId,
          tokenId: channel.tokenId,
          sourceModel: channel.sourceModel,
          priority: channel.priority,
          weight: channel.weight,
          enabled: channel.on,
        },
        { signal },
      );
      const channelId = savedResourceId(created);
      // 新增时未指定令牌，服务端可能在创建回执里返回实际选用的默认令牌。
      const tokenId: unknown = created.tokenId;
      if (channel.tokenId === null && tokenId != null) {
        if (typeof tokenId !== 'number' || !Number.isSafeInteger(tokenId) || tokenId <= 0) throw new Error(channelConflict);
        retained.set(channelId, { ...channel, tokenId });
      } else retained.set(channelId, channel);
    }
    if (retained.size !== draft.channels.length) throw new Error(channelConflict);
    for (const target of targets) commandResult(await api.deleteChannel(target, { signal }));
    const reread = await api.getManagementRouteChannels(id, { signal });
    for (const item of reread) {
      if (retained.has(item.id)) continue;
      if (removed.some((channel) => matchesRemovedChannel(item, channel))) throw new Error(unconfirmed);
      if (draft.channels.some((channel) => sameChannelIdentity(item, channel))) throw new Error(channelConflict);
    }
    const ordered = Array.from(retained, ([channelId, channel]) => {
      const actual = reread.find((item) => item.id === channelId);
      if (!actual || actual.routeId !== id || !sameChannelIdentity(actual, channel)) throw new Error(channelConflict);
      return { actual, priority: channel.priority };
    });
    const ordering = changedOrder(ordered);
    if (ordering.length) commandResult(await api.batchUpdateChannels(ordering, { signal }));
    return id;
  } catch (error) {
    const partial = `路由 ${id} 已保存部分配置`;
    const reason = error instanceof Error ? error.message : '保存失败';
    throw new Error(`${[partial, reason].join('；')}。保留草稿后可重试。`);
  }
}

const routeSwitch = {
  isOn: ({ enabled }: RouteItem) => enabled !== false,
  turn: (route: RouteItem, enabled: boolean): RouteItem => ({ ...route, enabled }),
  nameOf: ({ name, modelId }: RouteItem) => name || modelId,
  /** 一次启停多条路由时，服务器只重建一次。 */
  save: async (routes: readonly RouteItem[], enabled: boolean, options: ApiRequestOptions) => {
    const ids = routes.map(({ id }) => Number(id));
    if (ids.length === 1) {
      commandResult(await api.updateRoute(ids[0]!, { enabled }, options));
      return;
    }
    const { updatedCount } = commandResult(await api.batchUpdateRoutes({ ids, action: enabled ? 'enable' : 'disable' }, options));
    if (updatedCount === ids.length) return;
    // 回执没有逐条结果，交给 useSwitches 保留选择并重新读取实际状态。
    if (typeof updatedCount === 'number' && Number.isInteger(updatedCount) && updatedCount >= 0 && updatedCount < ids.length)
      throw new Error(`服务器仅更新了 ${ids.length} 条路由中的 ${updatedCount} 条`);
    throw new Error('服务器未返回有效的路由更新数量，请核对状态后重试');
  },
  atOnce: BATCH_LIMIT,
};

/** `view` 是当前的筛选、排序和页码，`inspected` 是正在编辑的路由。 */
export function useRoutesResources({ view, inspected }: { view: string; inspected: string | null }) {
  const { t } = useI18n();
  const defaults = useDomainResource(
    ['settings'],
    (signal) => api.routes.defaults({ signal }),
    { enabled: inspected === 'create' },
  );
  const resource = useDomainResource(
    ['routes', 'models', 'accounts', 'tokens', 'oauth', 'sites', 'settings'],
    async (signal) => {
      const [routes, marketplace, connections] = await Promise.all([
        api.getManagementRoutes({ signal }),
        api.getModelsMarketplace({ scope: 'known' }, { signal }),
        readConnections({ signal }),
      ]);
      const decisions: Record<string, RouteDecision> = {};
      for (let offset = 0; offset < routes.length; offset += 500) {
        const result = await api.getRouteWideDecisionsBatch(
          routes.slice(offset, offset + 500).map((route) => route.id),
          {},
          { signal },
        );
        Object.assign(decisions, result.decisions);
      }
      return { routes, decisions, models: marketplace.models, connections };
    },
  );
  const nameOf = useMemo(() => connectionNamer(resource.data?.connections ?? [], t), [resource.data, t]);
  const read = useMemo(() => projectRoutesResources(resource.data, nameOf), [resource.data, nameOf]);
  const routeSwitches = useSwitches<RouteItem>({
    ...routeSwitch,
    rows: read.routes,
    source: resource.data,
    domains: ['routes', 'models'],
    view,
  });
  const connectionSwitches = useSwitches<RouteAccount>({
    ...connectionSwitch,
    rows: read.accounts,
    source: resource.data,
    nameOf: ({ name }) => name,
    // 用到这个连接的路由可能跟着变成可用或不可用，先留在原处。
    onFlip: (flipped) => {
      const ids = new Set(flipped.map(({ id }) => id));
      routeSwitches.hold(
        read.routes.filter(({ channels }) => channels.some(({ accountId }) => ids.has(accountId))),
      );
    },
    view,
    drawer: inspected ?? '',
  });
  const connById = useMemo(() => {
    if (connectionSwitches.rows === read.accounts) return read.connById;
    const shown = new Map(connectionSwitches.rows.map(({ id, status }) => [id, ACCOUNT_STATES[status]]));
    return new Map(
      [...read.connById].map(([id, connection]) => [id, { ...connection, ...shown.get(connection.accountId) }]),
    );
  }, [read, connectionSwitches.rows]);
  return {
    resource,
    routes: routeSwitches.rows,
    accounts: connectionSwitches.rows,
    connById,
    /** 读到的那一刻的连接，不带刚拨动的结果，排序和归类用。 */
    readConnById: read.connById,
    modelById: read.modelById,
    nameOf,
    routeSwitches,
    connectionSwitches,
    defaults,
  };
}

export type RoutesResources = ReturnType<typeof useRoutesResources>;
