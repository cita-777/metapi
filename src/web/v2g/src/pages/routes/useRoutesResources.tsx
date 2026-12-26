import {
  createContext,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import {
  api,
  type ManagedRoute,
  type ManagedRouteChannel,
  type MarketplaceModel,
} from '../../../../api';
import { getAuthSession } from '../../../../authSession';
import { isAbortError } from '../../../../components/useAsyncResource';
import type { RouteDecision } from '../../../../../shared/tokenRouteContract';
import { invalidateDomains, useDomainResource } from '@/app/domainResources';
import { toast } from '@/components/ui/toast';
import { resolveBrand } from '@/lib/modelPresentation';
import type { Model } from '@/types';
import {
  routePayload,
  type ChannelRecord,
  type RouteItem,
  type RouteChannel,
  type RouteConnection,
  type Strategy,
} from './routePresentation';

export type RouteAction =
  | { type: 'connection.toggle'; ids: string[]; enabled: boolean }
  | { type: 'route.toggle'; ids: string[]; enabled: boolean }
  | { type: 'route.batchStrategy'; ids: string[]; strategy: Strategy }
  | { type: 'route.delete'; ids: string[] }
  | { type: 'route.clearCooldown'; ids: string[] }
  | { type: 'route.duplicate'; id: string; newId?: string }
  | {
      type: 'route.patchChannel';
      routeId: string;
      channelIndex: number;
      patch: Partial<RouteChannel>;
    }
  | { type: 'route.reorderChannels'; routeId: string; channels: RouteChannel[] };

const DONE: Record<RouteAction['type'], string> = {
  'connection.toggle': '连接已启用',
  'route.toggle': '修改已保存',
  'route.batchStrategy': '修改已保存',
  'route.delete': '路由已删除',
  'route.clearCooldown': '冷却已清除',
  'route.duplicate': '路由已复制',
  'route.patchChannel': '修改已保存',
  'route.reorderChannels': '修改已保存',
};

function connectionStatus(status: string | null | undefined): Pick<RouteConnection, 'status' | 'expired'> {
  const expired = status === 'expired';
  return { status: status === 'active' ? 'ok' : expired ? 'error' : 'off', expired };
}

function channelRecord(channel: ManagedRouteChannel): ChannelRecord {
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
      members: channel.routeUnit.members.map((member) => member.username ?? `账号 ${member.accountId}`),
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
) {
  const connections = new Map<string, RouteConnection>();
  const models: Model[] = (data?.models ?? []).map((model) => ({
    id: model.name,
    name: model.name,
    provider: resolveBrand(model.name)?.name ?? '其他',
    input: null,
    output: null,
    ctx: '',
    tags: model.tags,
  }));
  for (const model of data?.models ?? []) {
    for (const account of model.accounts) {
      const credentials = account.tokens.length ? account.tokens : [{ id: null, name: null }];
      for (const token of credentials) {
        const id = `candidate:${account.id}:${token.id ?? 'direct'}:${model.name}`;
        connections.set(id, {
          id,
          accountId: account.id,
          tokenId: token.id,
          sourceModel: model.name,
          name: [account.username ?? account.id, token.name].filter(Boolean).join(' · '),
          site: account.site,
          platform: account.platform ?? '',
          ...connectionStatus(account.status),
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
        accountId: channel.accountId,
        tokenId: channel.tokenId,
        sourceModel: channel.sourceModel,
        name: [
          channel.account.username ?? channel.accountId,
          channel.routeUnit?.name ?? channel.token?.name,
        ]
          .filter(Boolean)
          .join(' · '),
        site: channel.site.name,
        platform: channel.site.platform,
        ...connectionStatus(channel.account.status),
        latency: channel.successCount
          ? Math.round((channel.totalLatencyMs ?? 0) / channel.successCount)
          : 0,
        balance: channel.account.balance,
        models: channel.sourceModel ? [channel.sourceModel] : [],
        record: channelRecord(channel),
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
      matchedModelIds: (data?.models ?? [])
        .filter((model) => model.routeIds?.includes(route.id))
        .map((model) => model.name),
    };
  });
  const modelAccess = new Map(
    models.map((model) => [
      model.id,
      {
        connections: [...connections.values()].filter(
          (connection) => connection.sourceModel === model.id,
        ),
      },
    ]),
  );
  return {
    state: { routes, connections: [...connections.values()] },
    connById: connections,
    models,
    modelById: new Map(models.map((model) => [model.id, model])),
    modelAccess,
  };
}

export class RouteSaveError extends Error {
  constructor(
    message: string,
    readonly savedRouteId: number | null,
  ) {
    super(message);
  }
}

/** 换了档位或顺序的通道。档内顺序没变时沿用原来的序号，不牵动其他通道。 */
function changedOrder(ordered: { actual: ManagedRouteChannel; priority: number }[]) {
  const tiers = new Map<number, typeof ordered>();
  for (const item of ordered) tiers.set(item.priority, [...(tiers.get(item.priority) ?? []), item]);
  return [...tiers.values()].flatMap((tier) => {
    const kept = tier.every(({ actual }, index) => {
      const previous = tier[index - 1]?.actual;
      return !previous || previous.sortOrder < actual.sortOrder
        || (previous.sortOrder === actual.sortOrder && previous.id < actual.id);
    });
    return tier.flatMap(({ actual, priority }, index) => {
      const sortOrder = kept ? actual.sortOrder : index;
      return priority === (actual.priority ?? 0) && sortOrder === actual.sortOrder
        ? []
        : [{ id: actual.id, priority, sortOrder }];
    });
  });
}

export async function persistRouteDraft(draft: RouteItem, signal: AbortSignal): Promise<number> {
  const existingId = Number(draft.id);
  const saved = { id: Number.isSafeInteger(existingId) && existingId > 0 ? existingId : null };
  try {
    if (saved.id === null) saved.id = (await api.addRoute(routePayload(draft), { signal })).id;
    if (saved.id === null) throw new Error('服务端未返回路由 ID');
    if (saved.id === existingId) await api.updateRoute(saved.id, routePayload(draft), { signal });
    if (draft.routeMode === 'explicit_group') return saved.id;
    const current = await api.getManagementRouteChannels(saved.id, { signal });
    // A new route with no manual channels uses the server's automatic population workflow.
    if (!draft.channels.length && saved.id !== existingId) return saved.id;
    const retained = new Set<number>();
    for (const channel of draft.channels) {
      const actual =
        current.find((item) => String(item.id) === channel.id) ??
        current.find(
          (item) =>
            item.accountId === channel.accountId &&
            item.tokenId === channel.tokenId &&
            item.oauthRouteUnitId === channel.oauthRouteUnitId &&
            item.sourceModel === channel.sourceModel,
        );
      if (actual) {
        // 提交过的通道会被记成手动设置，之后不再跟着连接自动增减，所以只提交改过的内容。
        const stored = channelView(actual);
        const changes = {
          ...(channel.tokenId !== stored.tokenId && { tokenId: channel.tokenId }),
          ...(channel.weight !== stored.weight && { weight: channel.weight }),
          ...(channel.on !== stored.on && { enabled: channel.on }),
        };
        if (Object.keys(changes).length > 0) await api.updateChannel(actual.id, changes, { signal });
        retained.add(actual.id);
        continue;
      }
      if (channel.oauthRouteUnitId) throw new Error('OAuth 路由池已变化，请回读后重试');
      const created: { id: number } = await api.addChannel(
        saved.id,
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
      retained.add(created.id);
    }
    for (const channel of current) {
      if (!retained.has(channel.id)) await api.deleteChannel(channel.id, { signal });
    }
    const reread = await api.getManagementRouteChannels(saved.id, { signal });
    const ordered = draft.channels.flatMap((channel) => {
      const actual = reread.find(
        (item) =>
          retained.has(item.id) &&
          (String(item.id) === channel.id ||
            (item.accountId === channel.accountId &&
              item.tokenId === channel.tokenId &&
              item.oauthRouteUnitId === channel.oauthRouteUnitId &&
              item.sourceModel === channel.sourceModel)),
      );
      return actual ? [{ actual, priority: channel.priority }] : [];
    });
    const ordering = changedOrder(ordered);
    if (ordering.length) await api.batchUpdateChannels(ordering, { signal });
    return saved.id;
  } catch (error) {
    throw new RouteSaveError(
      `${[saved.id && `路由 ${saved.id} 已保存部分配置`, error instanceof Error ? error.message : '保存失败'].filter(Boolean).join('；')}。保留草稿后可重试。`,
      saved.id,
    );
  }
}

function useRoutesResourceState() {
  const resource = useDomainResource(
    ['routes', 'models', 'accounts', 'tokens', 'oauth', 'sites', 'settings'],
    async (signal) => {
      const [routes, marketplace, defaults] = await Promise.all([
        api.getManagementRoutes({ signal }),
        api.getModelsMarketplace({ scope: 'known' }, { signal }),
        api.getRouteDefaults({ signal }),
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
      return { routes, decisions, models: marketplace.models, defaultPreset: defaults.preset };
    },
  );
  const projection = useMemo(() => projectRoutesResources(resource.data), [resource.data]);
  const active = useRef<AbortController | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => () => active.current?.abort(), []);
  const mutate = async (action: RouteAction): Promise<boolean> => {
    if (active.current) return false;
    const controller = new AbortController();
    active.current = controller;
    setBusy(true);
    const session = getAuthSession();
    try {
      const signal = controller.signal;
      if (action.type === 'connection.toggle') {
        const ids = [
          ...new Set(
            action.ids
              .map((id) => projection.connById.get(id)?.accountId)
              .filter((id): id is number => id !== undefined),
          ),
        ];
        const result: { failedItems: Array<{ id: number; message: string }> } =
          await api.batchUpdateAccounts(
            { ids, action: action.enabled ? 'enable' : 'disable' },
            { signal },
          );
        if (result.failedItems.length)
          throw new Error(
            result.failedItems.map((item) => `${item.id}: ${item.message}`).join('；'),
          );
      }
      if (
        action.type === 'route.toggle' ||
        action.type === 'route.batchStrategy' ||
        action.type === 'route.clearCooldown' ||
        action.type === 'route.delete'
      ) {
        const results = await Promise.allSettled(
          action.ids.map((id) => {
            if (action.type === 'route.delete') return api.deleteRoute(Number(id), { signal });
            if (action.type === 'route.clearCooldown')
              return api.clearRouteCooldown(Number(id), { signal });
            if (action.type === 'route.toggle')
              return api.updateRoute(Number(id), { enabled: action.enabled }, { signal });
            return api.updateRoute(Number(id), { routingStrategy: action.strategy }, { signal });
          }),
        );
        const failures = results.flatMap((result, index) =>
          result.status === 'rejected'
            ? [`${action.ids[index]}: ${result.reason instanceof Error ? result.reason.message : String(result.reason)}`]
            : [],
        );
        if (failures.length)
          throw new Error(
            `已提交 ${results.length - failures.length} 项；失败 ${failures.join('；')}`,
          );
      }
      if (action.type === 'route.duplicate') await api.copyRoute(Number(action.id), { signal });
      if (action.type === 'route.patchChannel' || action.type === 'route.reorderChannels') {
        const route = projection.state.routes.find((item) => item.id === action.routeId);
        if (!route) throw new Error('路由不存在');
        if (route.routeMode === 'explicit_group') throw new Error('请在来源模型路由中编辑通道');
        if (action.type === 'route.reorderChannels')
          await api.batchUpdateChannels(
            action.channels.map((channel, sortOrder) => ({
              id: Number(channel.id),
              priority: channel.priority,
              sortOrder,
            })),
            { signal },
          );
        if (action.type === 'route.patchChannel') {
          const channel = route.channels[action.channelIndex];
          if (!channel) throw new Error('通道不存在');
          await api.updateChannel(
            Number(channel.id),
            {
              weight: action.patch.weight,
              priority: action.patch.priority,
              enabled: action.patch.on,
            },
            { signal },
          );
        }
      }
      toast.success(DONE[action.type]);
      return true;
    } catch (error) {
      if (!controller.signal.aborted && !isAbortError(error))
        toast.error(error instanceof Error ? error : '操作失败');
      return false;
    } finally {
      invalidateDomains(['routes', 'models', 'accounts', 'tokens', 'oauth'], session);
      await resource.reload({ silent: true });
      active.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  };
  return {
    ...projection,
    resource,
    busy,
    mutate,
    defaultPreset: resource.data?.defaultPreset ?? 'balanced',
  };
}

const RoutingContext = createContext<ReturnType<typeof useRoutesResourceState> | null>(null);
export function RoutingProvider({ children }: { children: ReactNode }) {
  const resources = useRoutesResourceState();
  return <RoutingContext.Provider value={resources}>{children}</RoutingContext.Provider>;
}
export function useRoutingResources() {
  const resources = useContext(RoutingContext);
  if (!resources) throw new Error('RoutingProvider is required');
  return resources;
}
