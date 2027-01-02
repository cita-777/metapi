import { lazy, useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { Copy, Download, Eye, Pencil, Power, Snowflake, Trash2, X } from 'lucide-react';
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
import { isDrawer, useAddress, useDrawerAddress, useFilters } from '@/components/shared/address';
import { BrandAvatar } from '@/components/shared/BrandAvatar';
import { Drawers } from '@/components/shared/Drawers';
import { FacetFilter } from '@/components/shared/FacetFilter';
import { inTurn } from '@/components/shared/inTurn';
import { Ledger } from '@/components/shared/Ledger';
import {
  ConfirmButton,
  CreateButton,
  Editor,
  EmptyMessage,
  PageHeading,
  listStatus,
} from '@/components/shared/ManagementUi';
import { RowMenu, type RowAction } from '@/components/shared/RowMenu';
import { flipPicked } from '@/components/shared/useSwitches';
import type { ApiRequestOptions } from '../../../api';
import { formatCompactNumber, formatInteger } from '../../../domain/displayFormat';
import { ResourceFeedback } from './management/ResourceFeedback';
import { api, useResourceAction } from './management/resourceQueries';
import { SplitBar } from './routes/SplitBar';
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
  hasCooldown,
  routeKind,
  routeMatchesModel,
  splitOf,
  standingOf,
  type RouteItem,
  type RouteKind,
  type Standing,
  type Strategy,
} from './routes/routePresentation';
import { BATCH_ID_LIMIT } from '../../../../shared/batchWrite.js';
import { confirmRouteWrite, useRoutesResources } from './routes/useRoutesResources';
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

/** 上方的分段列出要处理的路由，这里是其余几种状态。 */
const STATES: Record<string, { label: string; test: (standing: Standing, row: RouteRow) => boolean }> = {
  ready: { label: '有可用通道', test: ({ availability }) => availability === 'ready' },
  cooling: { label: '冷却或最近失败', test: (_, { cooling }) => cooling },
  enabled: { label: '已启用', test: ({ availability }) => availability !== 'disabled' },
  multiple: { label: '多条通道', test: (_, { route }) => route.channels.length > 1 },
  empty: { label: '没有通道', test: (_, { route }) => route.channels.length === 0 },
};

const FILTERS = {
  view: ['all', 'blocked', 'disabled'],
  brand: null,
  site: null,
  strategy: null,
  kind: null,
  state: [null, ...Object.keys(STATES)],
  endpoint: null,
} as const;
type View = (typeof FILTERS.view)[number];
const IN_VIEW: Record<View, (standing: Standing) => boolean> = {
  all: () => true,
  blocked: ({ availability }) => availability === 'blocked',
  disabled: ({ availability }) => availability === 'disabled',
};
/** 编辑器用的参数。tab 只有以前的链接里有，打开后一起去掉。 */
const DRAWER = ['edit', 'create', 'tab'] as const;

/** 筛选面板里的几组，与 FILTERS 的参数对应。 */
const FACETS = [
  { id: 'brand', label: '品牌', initialLimit: 12 },
  { id: 'site', label: '站点', initialLimit: 10 },
  { id: 'strategy', label: '调度方式' },
  { id: 'kind', label: '类型' },
  { id: 'state', label: '状态' },
  { id: 'endpoint', label: '接口' },
] as const;

interface RouteRow extends RouteSummary {
  id: string;
  sites: string[];
  connections: string[];
  endpoints: string[];
  cooling: boolean;
  /** 拨动开关之前的样子。换筛选之前按它排序和归类，刚拨过的留在原处。 */
  was: Standing;
}

export default function RoutesPage() {
  const { isNarrow } = useSidebar();
  const filters = useFilters(FILTERS);
  const { view, brand, site, strategy, kind, state: condition, endpoint } = filters.values;
  const order = useFilters({ sort: SORTS.map((item) => item.value) });
  const { sort } = order.values;

  const { closeDrawer, location } = useAddress();
  const { params, isOpen, open } = useDrawerAddress(DRAWER);
  const createFlag = isOpen && params.has('create');
  const editId = isOpen ? params.get('edit') : null;
  // 新建时 model 是预填的模型，其余时候是从模型广场带来的筛选。
  const model = useFilters({ model: null });
  const modelParam = model.values.model;
  const modelFilter = createFlag ? null : modelParam;

  const resources = useRoutesResources({
    view: `${filters.place} ${modelParam ?? ''}`,
    inspected: createFlag ? 'create' : editId,
  });
  const { resource, routes, accounts, connById, readConnById, modelIds, routeSwitches, defaults } = resources;
  const { missingTokens, endpointsByModel } = useRouteHints(Boolean(resource.data));
  const action = useResourceAction({ floating: true });
  const [batchStop, setBatchStop] = useState<AbortController>();
  useEffect(() => () => batchStop?.abort(), [batchStop]);
  const maintenance = useOperationsAction({ floating: true });

  // 草稿只在打开新建或换了预填的模型时生成一次，编辑到一半重新读取数据也不会丢。
  const creation = createFlag && resource.data && defaults.data
    ? { key: `create:${modelParam ?? ''}`, preset: defaults.data.preset }
    : null;
  const buildDraft = () => creation && { key: creation.key, route: buildDraftNewRoute(modelParam ?? '', creation.preset) };
  const [draftEntry, setDraftEntry] = useState<{ key: string; route: RouteItem } | null>(buildDraft);
  if (creation?.key !== draftEntry?.key) setDraftEntry(buildDraft());

  // 正在核对的草稿不能因路由从列表消失而被卸载。切换会话时资源会清空。
  const [dirtyRoute, setDirtyRoute] = useState<RouteItem>();
  const editingRoute = createFlag ? draftEntry?.route : routes.find((route) => route.id === editId)
    ?? (resource.data && dirtyRoute?.id === editId ? dirtyRoute : undefined);

  const closeEditor = useCallback(() => closeDrawer(DRAWER, createFlag ? ['model'] : []), [closeDrawer, createFlag]);

  // 若正在编辑的路由因重置快照或删除而不存在，自动清理 URL 中孤立的 ?edit= 参数
  useEffect(() => {
    if (!resource.loading && resource.data && !createFlag && editId && !editingRoute) closeEditor();
  }, [createFlag, editId, editingRoute, closeEditor, resource.loading, resource.data]);

  const openEditor = useCallback((id: string) => open({ edit: id }), [open]);

  const { placed } = routeSwitches;
  const summaries = useMemo<RouteRow[]>(
    () =>
      routes.map((route) => {
        const connections = route.channels.flatMap((channel) => connById.get(channel.connId) ?? []);
        const before = placed(route);
        return {
          id: route.id,
          route,
          name: route.name || route.modelId,
          sites: [...new Set(connections.map((connection) => connection.site))],
          connections: connections.map((connection) => channelName(route, connection)),
          endpoints: [...new Set(route.matchedModelIds.flatMap((id) => endpointsByModel.get(id) ?? []))],
          cooling: hasCooldown(route, connById),
          ...standingOf(route, connById),
          // 自己没有拨过的，用到的连接可能刚拨过，按读到时的连接算。
          was: before === route ? standingOf(route, readConnById) : standingOf(before),
        };
      }),
    [routes, placed, connById, readConnById, endpointsByModel],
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
  /** 每一组能选什么，各有几条路由。 */
  const facetItems = useMemo(() => {
    const siteCounts = new Map<string, number>();
    for (const row of summaries)
      for (const site of row.sites) siteCounts.set(site, (siteCounts.get(site) ?? 0) + 1);
    const endpointCounts = new Map<string, number>();
    for (const row of summaries)
      for (const type of row.endpoints) endpointCounts.set(type, (endpointCounts.get(type) ?? 0) + 1);
    return {
      brand: buildBrandFacets(routes.map((route) => route.modelId)),
      site: [...siteCounts]
        .sort((left, right) => right[1] - left[1])
        .map(([label, count]) => ({ key: label, label, translate: false, count })),
      strategy: (Object.keys(STRATEGIES) as Strategy[])
        .map((key) => ({
          key,
          label: STRATEGIES[key].label,
          count: routes.filter((route) => route.strategy === key).length,
        }))
        .filter((item) => item.count > 0),
      kind: (Object.keys(ROUTE_KINDS) as RouteKind[])
        .map((key) => ({
          key,
          label: ROUTE_KINDS[key],
          count: routes.filter((route) => routeKind(route) === key).length,
        }))
        .filter((item) => item.count > 0),
      state: Object.entries(STATES)
        .map(([key, { label, test }]) => ({ key, label, count: summaries.filter((row) => test(row, row)).length }))
        .filter((item) => item.count > 0),
      endpoint: [...endpointCounts]
        .sort((left, right) => right[1] - left[1])
        .map(([key, count]) => ({ key, label: endpointLabel(key), translate: false, count })),
    };
  }, [summaries, routes]);

  const scoped = useMemo(
    () =>
      summaries
        .filter(
          (row) => {
            const { route, sites, endpoints } = row;
            return (
              (!modelFilter || routeMatchesModel(route, modelFilter)) &&
              (!brand || brandKeyOf(route.modelId) === brand) &&
              (!strategy || route.strategy === strategy) &&
              (!site || sites.includes(site)) &&
              (!kind || routeKind(route) === kind) &&
              (!condition || STATES[condition].test(row.was, row)) &&
              (!endpoint || endpoints.includes(endpoint))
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
              return right.was.eligibleCount - left.was.eligibleCount || byName;
            case 'eligible':
              return left.was.eligibleCount - right.was.eligibleCount || byName;
            case 'name-desc':
              return -byName;
            default:
              return byName;
          }
        }),
    [summaries, modelFilter, brand, strategy, site, kind, condition, endpoint, sort],
  );
  const countIn = (id: View) => scoped.filter(IN_VIEW[id]).length;
  // 一条路由都没有时，标题旁的按钮用不上，只留说明和下一步。
  const noRoutes = Boolean(resource.data) && routes.length === 0;
  const hasUsableConnection = accounts.some(({ status }) => status === 'active');

  /** 服务器只能一条一条做的操作。没做成的写明是哪一条、为什么，并继续选着。 */
  const each = async (
    picked: readonly RouteItem[],
    job: (row: RouteItem, options: ApiRequestOptions) => Promise<unknown>,
    message: string,
    drop?: (ids: readonly string[]) => void,
  ) => {
    const result = await action.run(
      (options, say) =>
        inTurn(async () => {
          const kept = new Set<string>();
          const failedItems: { name: string; message: string }[] = [];
          for (const [index, row] of picked.entries()) {
            if (picked.length > 5) say(`正在处理 ${index + 1} / ${picked.length} 条路由`);
            try {
              await job(row, options);
            } catch (error) {
              if (options.signal?.aborted) throw error;
              kept.add(row.id);
              failedItems.push({ name: row.name || row.modelId, message: error instanceof Error ? error.message : '操作失败' });
            }
          }
          return { success: true, kept, failedItems };
        }),
      ['routes', 'models'],
      message,
      { single: picked.length === 1 },
    );
    if (result) drop?.(picked.filter(({ id }) => !result.kept.has(id)).map(({ id }) => id));
  };
  const cooldownAction = (picked: readonly RouteItem[], drop?: (ids: readonly string[]) => void) => ({
    label: picked.some(route => route.channels.some(channel => channel.oauthRouteUnitId))
      ? '清除冷却（含共享池）'
      : '清除冷却',
    icon: <Snowflake />,
    disabled: action.busy,
    onSelect: () => void each(picked, (row, options) => api.routes.clearCooldown(Number(row.id), options), '冷却已清除', drop),
  });
  const remove = (picked: readonly RouteItem[], drop?: (ids: readonly string[]) => void) =>
    void each(picked, async ({ id, updatedAt: expectedUpdatedAt }, options) => {
      confirmRouteWrite(await api.routes.remove({ id: Number(id), expectedUpdatedAt }, options), resources.sync.remember);
    }, '路由已删除', drop);
  /** 复制后接着打开新的一条，多半是要改它。 */
  const copy = async ({ id }: RouteItem) => {
    const copied = await action.run(
      (options) => inTurn(() => api.routes.copy(Number(id), options)),
      ['routes', 'models'],
      '路由已复制',
    );
    if (!copied) return;
    await resource.reload({ silent: true });
    openEditor(String(copied.id));
  };

  const menuOf = ({ id, route, name, cooling }: RouteRow): (RowAction | false)[] => [
    { label: '编辑', icon: <Pencil />, onSelect: () => openEditor(id) },
    modelIds.has(route.modelId) && {
      label: '查看模型',
      icon: <Eye />,
      to: `/models?inspect=${encodeURIComponent(route.modelId)}`,
    },
    isNarrow && {
      label: route.enabled === false ? '启用' : '停用',
      icon: <Power />,
      onSelect: () => void routeSwitches.set(route, route.enabled === false),
    },
    cooling && cooldownAction([route]),
    {
      label: '复制',
      icon: <Copy />,
      disabled: action.busy,
      onSelect: () => void copy(route),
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
      disabled: action.busy,
      confirm: {
        title: (
          <>
            删除路由 <span translate="no">{name}</span>？
          </>
        ),
        description: '应用不能再通过它调用对应的模型。连接和模型不受影响。',
        confirmLabel: '删除路由',
      },
      onSelect: () => remove([route]),
    },
  ];
  const batch = (ids: string[], drop: (ids: readonly string[]) => void) => {
    const picked = routes.filter(({ id }) => ids.includes(id));
    const setEnabled = async (on: boolean) => {
      const stop = picked.length > BATCH_ID_LIMIT ? new AbortController() : undefined;
      if (stop) setBatchStop(stop);
      try {
        await flipPicked(routeSwitches, picked, on, count => `${count} 条路由`, drop, stop?.signal);
      } finally {
        if (stop) setBatchStop(undefined);
      }
    };
    if (batchStop) return (
      <Button size="xs" variant="ghost" onClick={() => batchStop.abort()}>取消后续批次</Button>
    );
    const clear = cooldownAction(picked, drop);
    const download = () => {
      downloadJson('metapi-routes-selected', picked);
      toast.success(`已导出 ${picked.length} 条路由`);
    };
    const confirm = {
      title: `删除所选的 ${ids.length} 条路由？`,
      description: '应用不能再通过它们调用对应的模型。连接和模型不受影响。',
      confirmLabel: '删除路由',
    };
    const removePicked = () => remove(picked, drop);
    return (
      <>
        {isNarrow && (
          <RowMenu name="所选路由" items={[
            clear,
            { label: '导出', icon: <Download />, onSelect: download },
            { label: '删除', icon: <Trash2 />, disabled: action.busy, confirm, onSelect: removePicked },
          ]} />
        )}
        <Button size="xs" variant="ghost" onClick={() => setEnabled(true)}>
          启用
        </Button>
        <Button size="xs" variant="ghost" onClick={() => setEnabled(false)}>
          停用
        </Button>
        <DropdownMenu>
          <DropdownMenuTrigger>
            <Button size="xs" variant="ghost" disabled={action.busy}>
              调度方式
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="center">
            {(Object.keys(STRATEGIES) as Strategy[]).map((key) => (
              <DropdownMenuItem
                key={key}
                onClick={() =>
                  void each(
                    // 合并路由会联动修改独享来源的策略和版本，先按各自的原版本保存来源。
                    [...picked].sort((a, b) => Number(a.routeMode === 'explicit_group') - Number(b.routeMode === 'explicit_group')),
                    async ({ id, updatedAt: expectedUpdatedAt }, options) => {
                      confirmRouteWrite(await api.routes.update({ id: Number(id), routingStrategy: key, expectedUpdatedAt }, options), resources.sync.remember);
                    },
                    `调度方式已改为${STRATEGIES[key].label}`,
                    drop,
                  )
                }
              >
                {STRATEGIES[key].label}
              </DropdownMenuItem>
            ))}
          </DropdownMenuContent>
        </DropdownMenu>
        {!isNarrow && (
          <>
            <Button size="xs" variant="ghost" disabled={clear.disabled} onClick={clear.onSelect}>{clear.label}</Button>
            <Button size="xs" variant="ghost" onClick={download}>导出</Button>
            <ConfirmButton size="xs" variant="ghost" disabled={action.busy} {...confirm} onConfirm={removePicked}>
              删除
            </ConfirmButton>
          </>
        )}
      </>
    );
  };

  return (
    <div className="space-y-5" aria-busy={action.busy || resource.loading}>
      <PageHeading
        title="路由调度"
        count={resource.data ? routes.length : undefined}
        action={
          resource.data &&
          !noRoutes && (
            <>
              <RouteActions
                routes={routes}
                missingTokens={missingTokens}
                nameOf={resources.nameOf}
                action={maintenance}
              />
              <CreateButton onClick={() => open({ create: 1 })}>新建路由</CreateButton>
            </>
          )
        }
      />
      {resources.sync.pending.length > 0 && (
        <div role="alert" className="cb-pane flex flex-wrap items-center gap-2 p-3 text-sm">
          <span className="max-h-32 min-w-0 flex-1 overflow-y-auto break-words">
            <span>{resources.sync.error || '已保存更改，以下路由的通道尚未同步'}</span>
            <span translate="no" className="ml-1">
              {resources.sync.pending.map(id => {
                const route = routes.find(item => item.id === String(id));
                return route ? `#${id} ${route.name || route.modelId}` : `#${id}`;
              }).join('、')}
            </span>
          </span>
          <Button size="sm" disabled={resources.sync.busy} onClick={() => void resources.sync.retry()}>重试同步</Button>
        </div>
      )}
      <ResourceFeedback error={resource.error} retry={() => void resource.reload()} />
      {!modelFilter && <RoutePanel rows={panelRows} onOpen={openEditor} />}
      <Ledger
        label="路由"
        rows={scoped.filter(({ was }) => IN_VIEW[view](was))}
        openId={editingRoute?.id}
        pageSizes={[40, 80, 160]}
        status={listStatus(resource)}
        hasFilters={!noRoutes && (filters.narrowed || Boolean(modelFilter))}
        onClearFilters={() => {
          filters.clear();
          model.clear();
        }}
        searchText={({ route, name, sites, connections }) =>
          `${name} ${route.modelId} ${sites.join(' ')} ${connections.join(' ')}`
        }
        views={{
          label: '路由状态',
          value: view,
          onChange: filters.setter('view'),
          items: [
            { id: 'all', label: '全部', count: countIn('all') },
            { id: 'blocked', label: '没有可用通道', count: countIn('blocked') },
            { id: 'disabled', label: '已停用', count: countIn('disabled') },
          ],
        }}
        filters={
          routes.length > 0 && (
            <>
              <FacetFilter
                groups={FACETS.map((group) => ({
                  ...group,
                  items: facetItems[group.id],
                  value: filters.values[group.id],
                  onChange: filters.setter(group.id),
                }))}
                sort={{ value: sort, onChange: order.setter('sort'), items: [...SORTS] }}
              />
              {/* 从模型广场带入的模型范围 */}
              {modelFilter && (
                <Button size="sm" variant="tinted" aria-label="清除模型筛选" onClick={model.clear}>
                  <BrandAvatar model={modelFilter} size={14} />
                  <span translate="no" className="max-w-52 truncate">
                    {modelFilter}
                  </span>
                  <X />
                </Button>
              )}
            </>
          )
        }
        batch={batch}
        empty={
          accounts.length > 0 && !hasUsableConnection ? (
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
                    {maintenance.busy ? '正在生成…' : '按现有连接生成'}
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
          const { route, name, eligibleCount, availability } = row;
          const kind = routeKind(route);
          const requests = route.requestCount ?? 0;
          const calls = `${formatCompactNumber(requests)} 次请求`;
          const parts = splitOf(route, connById);
          const blocked = availability === 'blocked' && (
            <span className="shrink-0 font-medium text-[var(--cb-down)]">
              {parts.length === 0 ? '还没有通道' : '没有可用通道'}
            </span>
          );
          return {
            name,
            avatar: <RouteAvatar route={route} size={32} />,
            // 列表窄时放不下名字，分流画在名称下面，次数移到右上角。
            title: (
              <>
                <span translate="no" title={name} className="min-w-0 flex-1 truncate">
                  {name}
                </span>
                <span className="cb-faint shrink-0 text-xs font-normal tabular-nums @xl/paper:hidden">{calls}</span>
              </>
            ),
            subtitle: (
              <>
                <span className="flex h-5 items-center gap-2.5 @xl/paper:hidden">
                  {blocked}
                  {parts.length > 0 && <SplitBar bare parts={parts} className="flex-1" />}
                </span>
                <span className="flex min-w-0 gap-2.5 @max-xl/paper:hidden">
                  {blocked}
                  <span className="shrink-0 tabular-nums" title={formatInteger(requests)}>
                    {calls}
                  </span>
                  {route.strategy !== 'weighted' && <span className="shrink-0">{STRATEGIES[route.strategy].label}</span>}
                  {name !== route.modelId && kind !== 'group' && (
                    <span translate="no" title={route.modelId} className="truncate">
                      {route.modelId}
                    </span>
                  )}
                </span>
                <span className="sr-only">
                  {channelSummary(route.channels.length, eligibleCount, availability !== 'disabled')}
                </span>
              </>
            ),
            body: parts.length > 0 && (
              <SplitBar parts={parts} exact={route.strategy !== 'stable_first' && kind !== 'rule'} />
            ),
            control: (
              <Switch
                size="sm"
                className="ml-2 max-md:hidden"
                aria-label={`启用路由 ${name}`}
                {...routeSwitches.propsOf(route)}
              />
            ),
            menu: menuOf(row),
            failure: routeSwitches.failure(route),
            dim: availability === 'disabled',
            onOpen: () => openEditor(route.id),
          };
        }}
      />
      <Drawers>
        {createFlag && resource.data && !defaults.data && (
          <Editor title="新建路由的默认偏好" onClose={closeEditor}>
            <ResourceFeedback loading={defaults.loading} error={defaults.error} retry={() => void defaults.reload()} />
          </Editor>
        )}
        {editingRoute && (
          <RouteInspector
            key={editingRoute.id}
            initial={editingRoute}
            create={createFlag}
            resources={resources}
            onDirtyRoute={setDirtyRoute}
            onClose={closeEditor}
            onCreated={(id) => open({ edit: id, ...(!isDrawer(location.state) && { model: null }) })}
          />
        )}
      </Drawers>
    </div>
  );
}
