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
import { useI18n } from '../../../../i18n';
import type { RouteDecision } from '../../../../../shared/tokenRouteContract';
import { invalidateDomains, useDomainResource } from '@/app/domainResources';
import { toast } from '@/components/ui/toast';
import { resolveBrand } from '@/lib/modelPresentation';
import type { Model } from '@/types';
import {
  routePayload,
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
  | { type: 'route.duplicate'; id: string; newId?: string }
  | {
      type: 'route.patchChannel';
      routeId: string;
      channelIndex: number;
      patch: Partial<RouteChannel>;
    }
  | { type: 'route.reorderChannels'; routeId: string; channels: RouteChannel[] };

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
  directCredentialLabel = '直接凭据',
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
      const credentials = account.tokens.length
        ? account.tokens
        : [{ id: null, name: directCredentialLabel, isDefault: true }];
      for (const token of credentials) {
        const id = `candidate:${account.id}:${token.id ?? 'direct'}:${model.name}`;
        connections.set(id, {
          id,
          accountId: account.id,
          tokenId: token.id,
          sourceModel: model.name,
          name: `${account.username ?? account.id} · ${token.name} · ${model.name}`,
          site: account.site,
          platform: account.platform ?? '',
          status: account.status === 'active' ? 'ok' : 'off',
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
        name: `${channel.account.username ?? channel.accountId} · ${channel.routeUnit?.name ?? channel.token?.name ?? directCredentialLabel} · ${channel.sourceModel ?? ''}`,
        site: channel.site.name,
        platform: channel.site.platform,
        status: channel.account.status === 'active' ? 'ok' : 'off',
        latency: channel.successCount
          ? Math.round((channel.totalLatencyMs ?? 0) / channel.successCount)
          : 0,
        balance: channel.account.balance,
        models: channel.sourceModel ? [channel.sourceModel] : [],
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
      const payload = {
        tokenId: channel.tokenId,
        sourceModel: channel.sourceModel,
        priority: channel.priority,
        weight: channel.weight,
        enabled: channel.on,
      };
      if (actual) {
        await api.updateChannel(actual.id, payload, { signal });
        retained.add(actual.id);
        continue;
      }
      if (channel.oauthRouteUnitId) throw new Error('OAuth 路由池已变化，请回读后重试');
      const created: { id: number } = await api.addChannel(
        saved.id,
        { ...payload, accountId: channel.accountId },
        { signal },
      );
      retained.add(created.id);
    }
    for (const channel of current) {
      if (!retained.has(channel.id)) await api.deleteChannel(channel.id, { signal });
    }
    const reread = await api.getManagementRouteChannels(saved.id, { signal });
    const ordering = draft.channels.flatMap((channel, index) => {
      const actual = reread.find(
        (item) =>
          retained.has(item.id) &&
          (String(item.id) === channel.id ||
            (item.accountId === channel.accountId &&
              item.tokenId === channel.tokenId &&
              item.oauthRouteUnitId === channel.oauthRouteUnitId &&
              item.sourceModel === channel.sourceModel)),
      );
      return actual ? [{ id: actual.id, priority: channel.priority, sortOrder: index }] : [];
    });
    if (ordering.length) await api.batchUpdateChannels(ordering, { signal });
    return saved.id;
  } catch (error) {
    throw new RouteSaveError(
      `${saved.id ? `路由 ${saved.id} 已保存部分配置；` : ''}${error instanceof Error ? error.message : '保存失败'}。保留草稿后可重试。`,
      saved.id,
    );
  }
}

function useRoutesResourceState() {
  const { t } = useI18n();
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
  const projection = useMemo(
    () => projectRoutesResources(resource.data, t('直接凭据')),
    [resource.data, t],
  );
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
        action.type === 'route.delete'
      ) {
        const results = await Promise.allSettled(
          action.ids.map((id) => {
            if (action.type === 'route.delete') return api.deleteRoute(Number(id), { signal });
            if (action.type === 'route.toggle')
              return api.updateRoute(Number(id), { enabled: action.enabled }, { signal });
            return api.updateRoute(Number(id), { routingStrategy: action.strategy }, { signal });
          }),
        );
        const failures = results.flatMap((result, index) =>
          result.status === 'rejected' ? [`${action.ids[index]}: ${String(result.reason)}`] : [],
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
      toast.success('修改已保存');
      return true;
    } catch (error) {
      if (!controller.signal.aborted)
        toast.error(error instanceof Error ? error.message : '操作失败');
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
