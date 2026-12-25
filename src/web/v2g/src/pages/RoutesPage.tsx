import { lazy, Suspense, useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { Copy, Download, Eye, FlaskConical, Pencil, Power, Snowflake, Trash2, X } from 'lucide-react';
import { toast } from '@/components/ui/toast';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/overlays';
import { Button } from '@/components/ui/button';
import { Switch } from '@/components/ui/controls';
import { useSidebar } from '@/components/ui/sidebar';
import { BrandAvatar } from '@/components/shared/BrandAvatar';
import { FacetFilter, type FacetGroupConfig } from '@/components/shared/FacetFilter';
import { Ledger } from '@/components/shared/Ledger';
import {
  ConfirmButton,
  CreateButton,
  EmptyMessage,
  PageHeading,
  listStatus,
} from '@/components/shared/ManagementUi';
import type { RowAction } from '@/components/shared/RowMenu';
import { createUuid } from '../../../browser';
import { ResourceFeedback } from './management/ResourceFeedback';
import { ChannelLamps } from './routes/ChannelLamps';
import { RoutePanel, type RouteSummary } from './routes/RoutePanel';
import {
  ROUTE_KINDS,
  STRATEGIES,
  brandKeyOf,
  buildBrandFacets,
  buildDraftNewRoute,
  channelName,
  channelSummary,
  downloadJson,
  eligibleChannels,
  hasCooldown,
  routeKind,
  routeMatchesModel,
  type RouteItem,
  type RouteKind,
  type Strategy,
} from './routes/routePresentation';
import { RoutingProvider, useRoutingResources } from './routes/useRoutesResources';
import { RouteAvatar } from './routes/RouteAvatar';
import { useRouteHints } from './routes/useRouteHints';
import { endpointLabel } from './models/modelAccess';
import { RouteActions, rebuildRoutes } from './routes/RouteActions';
import { useOperationsAction } from './operations/useOperations';
import { addConnectionPath } from './management/siteSetup';
const RouteInspector = lazy(() =>
  import('./routes/RouteInspector').then((module) => ({
    default: module.RouteInspector,
  })),
);

const SORTS = [
  { value: 'requests', label: '使用最多' },
  { value: 'channels', label: '通道最多' },
  { value: 'channels-asc', label: '通道最少' },
  { value: 'eligible-desc', label: '可用通道最多' },
  { value: 'eligible', label: '可用通道最少' },
  { value: 'name', label: '名称 A–Z' },
  { value: 'name-desc', label: '名称 Z–A' },
] as const;
type Sort = (typeof SORTS)[number]['value'];
type View = 'all' | 'blocked' | 'disabled';

/** 上方的分段列出要处理的路由，这里是其余几种状态。 */
const STATES: Record<string, { label: string; test: (row: RouteRow) => boolean }> = {
  ready: { label: '有可用通道', test: (row) => row.availability === 'ready' },
  cooling: { label: '冷却或最近失败', test: (row) => row.cooling },
  enabled: { label: '已启用', test: (row) => row.availability !== 'disabled' },
  multiple: { label: '多条通道', test: (row) => row.route.channels.length > 1 },
  empty: { label: '没有通道', test: (row) => row.route.channels.length === 0 },
};

interface RouteRow extends RouteSummary {
  id: string;
  sites: string[];
  connections: string[];
  endpoints: string[];
  cooling: boolean;
}

export function RoutesPage() {
  return (
    <RoutingProvider>
      <RoutesContent />
    </RoutingProvider>
  );
}

function RoutesContent() {
  const { state, mutate, connById, modelById, modelAccess, resource, defaultPreset, busy } =
    useRoutingResources();
  const { isNarrow } = useSidebar();
  const maintenance = useOperationsAction();
  const [params, setParams] = useSearchParams();
  const [view, setView] = useState<View>('all');
  const [brandFilter, setBrandFilter] = useState<string | null>(null);
  const [strategyFilter, setStrategyFilter] = useState<string | null>(null);
  const [siteFilter, setSiteFilter] = useState<string | null>(null);
  const [kindFilter, setKindFilter] = useState<string | null>(null);
  const [stateFilter, setStateFilter] = useState<string | null>(null);
  const [endpointFilter, setEndpointFilter] = useState<string | null>(null);
  const { missingTokens, endpointsByModel } = useRouteHints(Boolean(resource.data));
  const [sort, setSort] = useState<Sort>('requests');

  const modelParam = params.get('model');
  const createFlag = params.has('create');
  const editId = params.get('edit');
  const simulate = params.get('tab') === 'simulate';

  // 新建路由草稿仅在进入新建态或切换预填模型时生成一次，避免连接启停导致 modelAccess 更新进而重挂载编辑器、丢失未保存改动
  const createKey = createFlag && resource.data ? `create:${modelParam ?? ''}` : null;
  const buildDraft = () =>
    createKey === null
      ? null
      : {
          key: createKey,
          route: buildDraftNewRoute(
            modelParam ?? '',
            modelParam ? (modelAccess.get(modelParam)?.connections ?? []) : [],
            defaultPreset,
          ),
        };
  const [draftEntry, setDraftEntry] = useState<{ key: string; route: RouteItem } | null>(buildDraft);
  if (createKey !== (draftEntry?.key ?? null)) setDraftEntry(buildDraft());

  const editingRoute = createFlag
    ? draftEntry?.route
    : state.routes.find((route) => route.id === editId);

  // 若正在编辑的路由因重置快照或删除而不存在，自动清理 URL 中孤立的 ?edit= 参数
  useEffect(() => {
    if (!resource.loading && resource.data && !createFlag && editId && !editingRoute) {
      const next = new URLSearchParams(params);
      next.delete('edit');
      next.delete('tab');
      setParams(next, { replace: true });
    }
  }, [createFlag, editId, editingRoute, params, setParams, resource.loading, resource.data]);

  const openEditor = useCallback(
    (id: string, tab?: 'simulate') => {
      const next = new URLSearchParams();
      if (modelParam && !createFlag) next.set('model', modelParam);
      next.set('edit', id);
      if (tab) next.set('tab', tab);
      setParams(next);
    },
    [modelParam, createFlag, setParams],
  );
  const openCreate = () => {
    const next = new URLSearchParams();
    next.set('create', '1');
    if (modelParam) next.set('model', modelParam);
    setParams(next);
  };
  const closeEditor = () => {
    const next = new URLSearchParams();
    if (modelParam && !createFlag) next.set('model', modelParam);
    setParams(next);
  };

  const summaries = useMemo<RouteRow[]>(
    () =>
      state.routes.map((route) => {
        const connections = route.channels.flatMap((channel) => connById.get(channel.connId) ?? []);
        const eligibleCount = eligibleChannels(route).length;
        return {
          id: route.id,
          route,
          name: route.name || modelById.get(route.modelId)?.name || route.modelId,
          sites: [...new Set(connections.map((connection) => connection.site))],
          connections: connections.map((connection) => channelName(route, connection)),
          endpoints: [...new Set(route.matchedModelIds.flatMap((id) => endpointsByModel.get(id) ?? []))],
          cooling: hasCooldown(route, connById),
          eligibleCount,
          availability:
            route.enabled === false ? 'disabled' : eligibleCount > 0 ? 'ready' : 'blocked',
        };
      }),
    [state.routes, connById, modelById, endpointsByModel],
  );
  // 灯阵按品牌排列，同一品牌的模型挨在一起。
  const panelRows = useMemo(
    () =>
      [...summaries].sort(
        (left, right) =>
          brandKeyOf(left.route.modelId).localeCompare(brandKeyOf(right.route.modelId)) ||
          left.name.localeCompare(right.name),
      ),
    [summaries],
  );
  const facets: FacetGroupConfig[] = useMemo(() => {
    const siteCounts = new Map<string, number>();
    for (const row of summaries)
      for (const site of row.sites) siteCounts.set(site, (siteCounts.get(site) ?? 0) + 1);
    const endpointCounts = new Map<string, number>();
    for (const row of summaries)
      for (const type of row.endpoints) endpointCounts.set(type, (endpointCounts.get(type) ?? 0) + 1);
    return [
      {
        id: 'brand',
        label: '品牌',
        items: buildBrandFacets(state.routes.map((route) => route.modelId)),
        value: brandFilter,
        onChange: setBrandFilter,
        initialLimit: 12,
      },
      {
        id: 'site',
        label: '站点',
        items: [...siteCounts]
          .sort((left, right) => right[1] - left[1])
          .map(([label, count]) => ({ key: label, label, translate: false, count })),
        value: siteFilter,
        onChange: setSiteFilter,
        initialLimit: 10,
      },
      {
        id: 'strategy',
        label: '调度方式',
        items: (Object.keys(STRATEGIES) as Strategy[])
          .map((key) => ({
            key,
            label: STRATEGIES[key].label,
            count: state.routes.filter((route) => route.strategy === key).length,
          }))
          .filter((item) => item.count > 0),
        value: strategyFilter,
        onChange: setStrategyFilter,
      },
      {
        id: 'kind',
        label: '类型',
        items: (Object.keys(ROUTE_KINDS) as RouteKind[])
          .map((key) => ({
            key,
            label: ROUTE_KINDS[key],
            count: state.routes.filter((route) => routeKind(route) === key).length,
          }))
          .filter((item) => item.count > 0),
        value: kindFilter,
        onChange: setKindFilter,
      },
      {
        id: 'state',
        label: '状态',
        items: Object.entries(STATES)
          .map(([key, { label, test }]) => ({ key, label, count: summaries.filter(test).length }))
          .filter((item) => item.count > 0),
        value: stateFilter,
        onChange: setStateFilter,
      },
      {
        id: 'endpoint',
        label: '接口',
        items: [...endpointCounts]
          .sort((left, right) => right[1] - left[1])
          .map(([key, count]) => ({ key, label: endpointLabel(key), translate: false, count })),
        value: endpointFilter,
        onChange: setEndpointFilter,
      },
    ];
  }, [summaries, state.routes, brandFilter, siteFilter, strategyFilter, kindFilter, stateFilter, endpointFilter]);

  const scoped = useMemo(
    () =>
      summaries
        .filter(
          (row) => {
            const { route, sites, endpoints } = row;
            return (
              (!modelParam || createFlag || routeMatchesModel(route, modelParam)) &&
              (!brandFilter || brandKeyOf(route.modelId) === brandFilter) &&
              (!strategyFilter || route.strategy === strategyFilter) &&
              (!siteFilter || sites.includes(siteFilter)) &&
              (!kindFilter || routeKind(route) === kindFilter) &&
              (!stateFilter || STATES[stateFilter].test(row)) &&
              (!endpointFilter || endpoints.includes(endpointFilter))
            );
          },
        )
        .sort((left, right) => {
          const byName = left.name.localeCompare(right.name);
          switch (sort) {
            case 'requests':
              return (right.route.requestCount ?? 0) - (left.route.requestCount ?? 0) || byName;
            case 'channels':
              return right.route.channels.length - left.route.channels.length || byName;
            case 'channels-asc':
              return left.route.channels.length - right.route.channels.length || byName;
            case 'eligible-desc':
              return right.eligibleCount - left.eligibleCount || byName;
            case 'eligible':
              return left.eligibleCount - right.eligibleCount || byName;
            case 'name-desc':
              return -byName;
            default:
              return byName;
          }
        }),
    [
      summaries,
      modelParam,
      createFlag,
      brandFilter,
      strategyFilter,
      siteFilter,
      kindFilter,
      stateFilter,
      endpointFilter,
      sort,
    ],
  );
  const views: Record<View, RouteRow[]> = {
    all: scoped,
    blocked: scoped.filter((row) => row.availability === 'blocked'),
    disabled: scoped.filter((row) => row.availability === 'disabled'),
  };
  // 一条路由都没有时，标题旁的按钮用不上，只留说明和下一步。
  const noRoutes = Boolean(resource.data) && state.routes.length === 0;
  const hasConnections = state.connections.length > 0;
  const hasUsableConnection = state.connections.some(
    (connection) => connection.status === 'ok' && !connection.expired,
  );

  const menuOf = ({ id, route, name, cooling }: RouteRow): (RowAction | false)[] => [
    { label: '编辑', icon: <Pencil />, onSelect: () => openEditor(id) },
    { label: '模拟选路', icon: <FlaskConical />, onSelect: () => openEditor(id, 'simulate') },
    modelById.has(route.modelId) && {
      label: '查看模型',
      icon: <Eye />,
      to: `/models?inspect=${encodeURIComponent(route.modelId)}`,
    },
    isNarrow && {
      label: route.enabled === false ? '启用' : '停用',
      icon: <Power />,
      disabled: busy,
      onSelect: () => {
        void mutate({ type: 'route.toggle', ids: [id], enabled: route.enabled === false });
      },
    },
    cooling && {
      label: '清除冷却',
      icon: <Snowflake />,
      disabled: busy,
      onSelect: () => {
        void mutate({ type: 'route.clearCooldown', ids: [id] });
      },
    },
    {
      label: '复制',
      icon: <Copy />,
      disabled: busy,
      onSelect: () => {
        void mutate({ type: 'route.duplicate', id, newId: createUuid() });
      },
    },
    {
      label: '导出',
      icon: <Download />,
      onSelect: () => {
        downloadJson(`route-${id}`, route);
        toast.success('路由已导出');
      },
    },
    {
      label: '删除',
      icon: <Trash2 />,
      disabled: busy,
      confirm: {
        title: (
          <>
            删除路由 <span translate="no">{name}</span>？
          </>
        ),
        description: '应用不能再通过它调用对应的模型。连接和模型不受影响。',
        confirmLabel: '删除路由',
      },
      onSelect: () => {
        void mutate({ type: 'route.delete', ids: [id] });
      },
    },
  ];
  const batch = (ids: string[], clear: () => void) => {
    const item = (label: string, onClick: () => void) => (
      <Button key={label} size="xs" variant="ghost" disabled={busy} onClick={onClick}>
        {label}
      </Button>
    );
    return (
      <>
        {item('启用', () => void mutate({ type: 'route.toggle', ids, enabled: true }))}
        {item('停用', () => void mutate({ type: 'route.toggle', ids, enabled: false }))}
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button size="xs" variant="ghost" disabled={busy}>
              调度方式
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="center">
            {(Object.keys(STRATEGIES) as Strategy[]).map((key) => (
              <DropdownMenuItem
                key={key}
                onSelect={() => void mutate({ type: 'route.batchStrategy', ids, strategy: key })}
              >
                {STRATEGIES[key].label}
              </DropdownMenuItem>
            ))}
          </DropdownMenuContent>
        </DropdownMenu>
        {item('清除冷却', () => void mutate({ type: 'route.clearCooldown', ids }))}
        {item('导出', () => {
          downloadJson(
            'metapi-routes-selected',
            state.routes.filter((route) => ids.includes(route.id)),
          );
          toast.success(`已导出 ${ids.length} 条路由`);
        })}
        <ConfirmButton
          size="xs"
          variant="ghost"
          disabled={busy}
          title={<>删除所选的 {ids.length} 条路由？</>}
          description="应用不能再通过它们调用对应的模型。连接和模型不受影响。"
          confirmLabel="删除路由"
          onConfirm={() => {
            void mutate({ type: 'route.delete', ids }).then((done) => {
              if (done) clear();
            });
          }}
        >
          删除
        </ConfirmButton>
      </>
    );
  };

  return (
    <div className="space-y-5" aria-busy={busy || resource.loading}>
      <PageHeading
        title="路由调度"
        count={resource.data ? state.routes.length : undefined}
        action={
          resource.data &&
          !noRoutes && (
            <>
              <RouteActions routes={state.routes} missingTokens={missingTokens} action={maintenance} />
              <CreateButton onClick={openCreate}>新建路由</CreateButton>
            </>
          )
        }
      />
      <ResourceFeedback
        error={resource.error ?? maintenance.error}
        notice={maintenance.notice}
        retry={() => void resource.reload()}
      />
      {(!modelParam || createFlag) && <RoutePanel rows={panelRows} onOpen={openEditor} />}
      <Ledger
        label="路由"
        rows={views[view]}
        twoColumns
        pageSizes={[40, 80, 160]}
        status={listStatus(resource)}
        hasFilters={
          !noRoutes && (
            view !== 'all' ||
            facets.some((group) => group.value !== null) ||
            Boolean(modelParam && !createFlag)
          )
        }
        resetKey={[...facets.map((group) => group.value), sort].join()}
        onClearFilters={() => {
          setView('all');
          facets.forEach((group) => group.onChange(null));
          if (modelParam && !createFlag) setParams({});
        }}
        searchText={({ route, name, sites, connections }) =>
          `${name} ${route.modelId} ${sites.join(' ')} ${connections.join(' ')}`
        }
        views={{
          label: '路由状态',
          value: view,
          onChange: setView,
          items: [
            { id: 'all', label: '全部', count: views.all.length },
            { id: 'blocked', label: '没有可用通道', count: views.blocked.length },
            { id: 'disabled', label: '已停用', count: views.disabled.length },
          ],
        }}
        filters={
          state.routes.length > 0 && (
            <>
              <FacetFilter
                groups={facets}
                sort={{ value: sort, onChange: setSort, items: [...SORTS] }}
              />
              {/* 从模型广场带入的模型范围 */}
              {modelParam && !createFlag && (
                <Button
                  size="sm"
                  variant="tinted"
                  aria-label="清除模型筛选"
                  onClick={() => setParams({})}
                >
                  <BrandAvatar model={modelParam} size={14} />
                  <span translate="no" className="max-w-52 truncate">
                    {modelParam}
                  </span>
                  <X />
                </Button>
              )}
            </>
          )
        }
        batch={batch}
        empty={
          hasConnections && !hasUsableConnection ? (
            <EmptyMessage
              title="没有可用的连接"
              state="warning"
              action={
                <Button asChild>
                  <Link to="/sites">查看连接</Link>
                </Button>
              }
            >
              连接已停用或凭据已失效
            </EmptyMessage>
          ) : (
            <EmptyMessage
              title="还没有路由"
              action={
                hasUsableConnection ? (
                  <Button disabled={maintenance.busy} onClick={() => void rebuildRoutes(maintenance)}>
                    按现有连接生成
                  </Button>
                ) : (
                  <Button asChild>
                    <Link to={addConnectionPath()}>添加连接</Link>
                  </Button>
                )
              }
            >
              添加连接后会自动生成，不用手动新建
            </EmptyMessage>
          )
        }
        line={(row) => {
          const { route, name, sites, eligibleCount, availability } = row;
          const partial = availability === 'ready' && eligibleCount < route.channels.length;
          return {
            name,
            avatar: <RouteAvatar route={route} size={32} />,
            // 列表窄时放不下两栏，通道灯顶替站点名。
            subtitle:
              availability === 'blocked' ? (
                <span className="font-medium text-[var(--cb-down)]">
                  {route.channels.length === 0 ? '还没有通道' : '没有可用通道'}
                </span>
              ) : (
                <>
                  <span className="flex h-5 items-center @xl/paper:hidden">
                    <ChannelLamps route={route} connById={connById} />
                  </span>
                  <span className="@max-xl/paper:hidden">
                    {partial ? (
                      channelSummary(route.channels.length, eligibleCount, true)
                    ) : (
                      <>
                        {route.strategy !== 'weighted' && <span className="mr-2">{STRATEGIES[route.strategy].label}</span>}
                        <span translate="no" title={sites.join('、')}>
                          {name === route.modelId ? sites.join('、') : route.modelId}
                        </span>
                      </>
                    )}
                  </span>
                </>
              ),
            cells: [
              {
                id: 'channels',
                className: 'flex justify-end @xl/paper:min-w-16',
                content: (
                  <>
                    <span className="@max-xl/paper:hidden">
                      <ChannelLamps route={route} connById={connById} />
                    </span>
                    <span className="sr-only">
                      {channelSummary(route.channels.length, eligibleCount, availability !== 'disabled')}
                    </span>
                  </>
                ),
              },
            ],
            control: (
              <Switch
                size="sm"
                className="ml-2 max-md:hidden"
                aria-label={`启用路由 ${name}`}
                disabled={busy}
                checked={route.enabled !== false}
                onCheckedChange={(enabled) => {
                  void mutate({ type: 'route.toggle', ids: [route.id], enabled });
                }}
              />
            ),
            menu: menuOf(row),
            dim: availability === 'disabled',
            onOpen: () => openEditor(route.id),
          };
        }}
      />
      {editingRoute && (
        <Suspense fallback={null}>
          <RouteInspector
            key={editingRoute.id}
            initial={editingRoute}
            create={createFlag}
            simulateOnOpen={simulate}
            onClose={closeEditor}
          />
        </Suspense>
      )}
    </div>
  );
}

export default RoutesPage;
