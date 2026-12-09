import { lazy, Suspense, useDeferredValue, useCallback, useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  ArrowDownWideNarrow,
  ArrowUpNarrowWide,
  Download,
  Pause,
  Play,
  Plus,
  Shuffle,
  Trash2,
  X,
} from 'lucide-react';
import { toast } from '@/components/ui/toast';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/overlays';
import { Badge } from '@/components/ui/primitives';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/primitives';
import { Checkbox } from '@/components/ui/controls';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuTrigger,
} from '@/components/ui/overlays';
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from '@/components/ui/primitives';
import { SearchField } from '@/components/ui/controls';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/controls';
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/overlays';
import { BrandAvatar } from '@/components/shared/BrandAvatar';
import { FacetFilterBar, type FacetGroupConfig } from '@/components/shared/FacetFilterBar';
import { PaginationBar } from '@/components/shared/PaginationBar';
import { PiButton, PiMascot, type PiState } from '@/components/shared/PiMascot';
import { CorbelRiseTitle } from '@/components/ui/corbel-dashboard';
import { RouteRow } from '@/pages/routes/RouteRow';
const RouteInspector = lazy(() =>
  import('@/pages/routes/RouteInspector').then((m) => ({
    default: m.RouteInspector,
  })),
);
import {
  STRATEGIES,
  brandKeyOf,
  buildBrandFacets,
  buildDraftNewRoute,
  downloadJson,
  eligibleChannels,
  routeMatchesModel,
  siteColor,
  type RouteItem,
  type Strategy,
} from '@/pages/routes/routePresentation';
import { RoutingProvider, useRoutingResources } from './routes/useRoutesResources';
import { RouteMaintenance } from './routes/RouteMaintenance';

type RouteSort = 'channels' | 'eligible' | 'name' | 'state';

export function RoutesPage() {
  return (
    <RoutingProvider>
      <RoutesContent />
    </RoutingProvider>
  );
}

function RoutesContent() {
  const { state, mutate, connById, modelAccess, resource, defaultPreset, busy } =
    useRoutingResources();
  const [params, setParams] = useSearchParams();

  const [query, setQuery] = useState('');
  const deferredQuery = useDeferredValue(query);
  const [statusFilter, setStatusFilter] = useState<string | null>(null);
  const [brandFilter, setBrandFilter] = useState<string | null>(null);
  const [strategyFilter, setStrategyFilter] = useState<string | null>(null);
  const [siteFilter, setSiteFilter] = useState<string | null>(null);
  const [sort, setSort] = useState<RouteSort>('channels');
  const [dir, setDir] = useState<'asc' | 'desc'>('desc');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set());
  const [pendingDelete, setPendingDelete] = useState<string[]>([]);

  const modelParam = params.get('model');
  const createFlag = params.has('create');
  const editId = params.get('edit');
  const inspectorTab = params.get('tab') === 'simulate' ? 'simulate' : 'config';

  // 新建路由草稿仅在进入新建态或切换预填模型时生成一次，避免连接启停导致 modelAccess 更新进而重挂载编辑器、丢失未保存改动
  const createKey = createFlag && resource.data ? `create:${modelParam ?? ''}` : null;
  const [draftEntry, setDraftEntry] = useState<{
    key: string;
    route: RouteItem;
  } | null>(() =>
    createKey
      ? {
          key: createKey,
          route: buildDraftNewRoute(
            modelParam ?? '',
            modelParam ? (modelAccess.get(modelParam)?.connections ?? []) : [],
            defaultPreset,
          ),
        }
      : null,
  );

  if (createKey !== (draftEntry?.key ?? null)) {
    setDraftEntry(
      createKey
        ? {
            key: createKey,
            route: buildDraftNewRoute(
              modelParam ?? '',
              modelParam ? (modelAccess.get(modelParam)?.connections ?? []) : [],
              defaultPreset,
            ),
          }
        : null,
    );
  }

  const editingRoute = createFlag ? draftEntry?.route : state.routes.find((r) => r.id === editId);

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

  // 每条路由衍生索引
  const enriched = useMemo(
    () =>
      state.routes.map((route) => {
        const sites = [
          ...new Set(
            route.channels.map((ch) => connById.get(ch.connId)?.site).filter(Boolean) as string[],
          ),
        ];
        const connNames = route.channels
          .map((ch) => connById.get(ch.connId)?.name ?? '')
          .filter(Boolean);
        const eligible = eligibleChannels(route, state.connections);
        const availability =
          route.enabled === false ? 'disabled' : eligible.length > 0 ? 'ready' : 'blocked';
        return {
          route,
          sites,
          connNames,
          eligibleCount: eligible.length,
          availability,
        };
      }),
    [state.routes, state.connections, connById],
  );

  // 分面计数
  const statusItems = useMemo(() => {
    let on = 0;
    let off = 0;
    let ready = 0;
    let blocked = 0;
    let multi = 0;
    let regex = 0;
    let empty = 0;
    for (const item of enriched) {
      if (item.route.enabled !== false) on += 1;
      else off += 1;
      if (item.availability === 'ready') ready += 1;
      if (item.availability === 'blocked') blocked += 1;
      if (item.route.channels.length > 1) multi += 1;
      if (item.route.modelId.startsWith('re:')) regex += 1;
      if (item.route.channels.length === 0) empty += 1;
    }
    return [
      { key: 'ready', label: '可调度', count: ready },
      { key: 'on', label: '已启用', count: on },
      { key: 'off', label: '已停用', count: off },
      { key: 'blocked', label: '无可用通道', count: blocked },
      { key: 'multi', label: '多通道', count: multi },
      { key: 'regex', label: '正则规则', count: regex },
      { key: 'empty', label: '无通道', count: empty },
    ];
  }, [enriched]);

  const brandItems = useMemo(
    () => buildBrandFacets(state.routes.map((r) => r.modelId)),
    [state.routes],
  );

  const strategyItems = useMemo(
    () =>
      (Object.keys(STRATEGIES) as Strategy[]).map((key) => ({
        key,
        label: STRATEGIES[key].label,
        count: state.routes.filter((r) => r.strategy === key).length,
      })),
    [state.routes],
  );

  const siteItems = useMemo(() => {
    const counts = new Map<string, number>();
    for (const item of enriched) {
      for (const s of item.sites) counts.set(s, (counts.get(s) ?? 0) + 1);
    }
    return [...counts.entries()]
      .sort((a, b) => b[1] - a[1])
      .map(([label, count]) => ({
        key: label,
        label,
        translate: false,
        count,
        siteAccent: siteColor(label),
      }));
  }, [enriched]);

  const filtered = useMemo(() => {
    const needle = deferredQuery.trim().toLowerCase();
    const out = enriched.filter((item) => {
      const { route, sites, connNames, availability } = item;
      if (modelParam && !createFlag && !routeMatchesModel(route, modelParam)) {
        return false;
      }
      if (
        needle &&
        !`${route.name ?? ''} ${route.modelId} ${sites.join(' ')} ${connNames.join(' ')}`
          .toLowerCase()
          .includes(needle)
      ) {
        return false;
      }
      if (statusFilter === 'ready' && availability !== 'ready') return false;
      if (statusFilter === 'on' && route.enabled === false) return false;
      if (statusFilter === 'off' && route.enabled !== false) return false;
      if (statusFilter === 'blocked' && availability !== 'blocked') return false;
      if (statusFilter === 'multi' && route.channels.length < 2) return false;
      if (statusFilter === 'regex' && !route.modelId.startsWith('re:')) return false;
      if (statusFilter === 'empty' && route.channels.length > 0) return false;
      if (brandFilter && brandKeyOf(route.modelId) !== brandFilter) return false;
      if (strategyFilter && route.strategy !== strategyFilter) return false;
      if (siteFilter && !sites.includes(siteFilter)) return false;
      return true;
    });

    const sign = dir === 'asc' ? 1 : -1;
    const score = (item: (typeof enriched)[number]) => {
      if (sort === 'name') {
        return (item.route.name || item.route.modelId).toLowerCase();
      }
      if (sort === 'eligible') return item.eligibleCount;
      if (sort === 'state') return Number(item.route.enabled !== false);
      return item.route.channels.length;
    };
    return out.sort((a, b) => {
      const x = score(a);
      const y = score(b);
      if (x < y) return -1 * sign;
      if (x > y) return 1 * sign;
      return (a.route.name || a.route.modelId).localeCompare(b.route.name || b.route.modelId);
    });
  }, [
    enriched,
    modelParam,
    createFlag,
    deferredQuery,
    statusFilter,
    brandFilter,
    strategyFilter,
    siteFilter,
    sort,
    dir,
  ]);

  useEffect(() => {
    setPage(1);
  }, [
    deferredQuery,
    statusFilter,
    brandFilter,
    strategyFilter,
    siteFilter,
    modelParam,
    sort,
    dir,
    pageSize,
  ]);

  const pageCount = Math.max(1, Math.ceil(filtered.length / pageSize));
  const safePage = Math.min(page, pageCount);
  useEffect(() => {
    if (page > pageCount) setPage(pageCount);
  }, [page, pageCount]);
  const pageItems = useMemo(
    () => filtered.slice((safePage - 1) * pageSize, safePage * pageSize),
    [filtered, safePage, pageSize],
  );

  // 仅保留当前筛选范围内的有效选中 ID（保留同筛选跨页选择，避免误操作隐藏项）
  const validSelectedIds = useMemo(() => {
    const visible = new Set(filtered.map((item) => item.route.id));
    return [...selectedIds].filter((id) => visible.has(id));
  }, [selectedIds, filtered]);

  const pageSelectedCount = pageItems.filter((item) => selectedIds.has(item.route.id)).length;
  const allPageSelected = pageItems.length > 0 && pageSelectedCount === pageItems.length;
  const somePageSelected = pageSelectedCount > 0 && pageSelectedCount < pageItems.length;

  const toggleSelect = useCallback((id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }, []);

  const togglePageAll = (checked: boolean) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      for (const item of pageItems) {
        if (checked) next.add(item.route.id);
        else next.delete(item.route.id);
      }
      return next;
    });
  };

  const totalChannels = useMemo(
    () => state.routes.reduce((sum, r) => sum + r.channels.length, 0),
    [state.routes],
  );
  const readyCount = useMemo(
    () => enriched.filter((e) => e.availability === 'ready').length,
    [enriched],
  );
  const blockedCount = useMemo(
    () => enriched.filter((e) => e.availability === 'blocked').length,
    [enriched],
  );

  const filterGroups: FacetGroupConfig[] = [
    {
      id: 'status',
      label: '状态',
      items: statusItems,
      value: statusFilter,
      onChange: setStatusFilter,
    },
    {
      id: 'brand',
      label: '品牌',
      items: brandItems,
      value: brandFilter,
      onChange: setBrandFilter,
      initialLimit: 12,
    },
    {
      id: 'strategy',
      label: '策略',
      items: strategyItems,
      value: strategyFilter,
      onChange: setStrategyFilter,
    },
    {
      id: 'site',
      label: '站点',
      items: siteItems,
      value: siteFilter,
      onChange: setSiteFilter,
      initialLimit: 10,
    },
  ];

  const resetAllFilters = () => {
    setQuery('');
    setStatusFilter(null);
    setBrandFilter(null);
    setStrategyFilter(null);
    setSiteFilter(null);
    if (modelParam && !createFlag) setParams({});
  };

  const headerPiState: PiState =
    filtered.length === 0
      ? 'warning'
      : readyCount > 0
        ? 'success'
        : blockedCount > 0
          ? 'warning'
          : 'idle';
  const headerPiGreeting =
    readyCount > 0
      ? `${readyCount} 条路由可调度`
      : blockedCount > 0
        ? `${blockedCount} 条待启用连接`
        : `共 ${state.routes.length} 条路由规则`;

  return (
    <div className="space-y-4" aria-busy={busy || resource.loading}>
      {resource.loading && (
        <p role="status" className="text-sm text-muted-foreground">
          正在读取路由与实时决策…
        </p>
      )}
      {resource.error && (
        <p role="alert" className="text-sm text-destructive">
          {resource.error.message}
          <Button variant="ghost" onClick={() => void resource.reload()}>
            重试
          </Button>
        </p>
      )}
      {/* 页头 */}
      <div className="flex flex-wrap items-end justify-between gap-4 pb-0.5">
        <div className="flex items-center gap-3.5">
          <PiButton
            state={headerPiState}
            size={48}
            bubbleSide="right"
            label="路由调度吉祥物 π"
            greeting={headerPiGreeting}
          />
          <div className="space-y-1.5">
            <CorbelRiseTitle text="路由调度" />
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-[var(--cb-muted)] tabular-nums">
              <span>
                共{' '}
                <strong className="font-semibold text-[var(--cb-text)]">
                  {state.routes.length.toLocaleString()}
                </strong>{' '}
                条路由
              </span>
              <span>
                <strong className="font-semibold text-[var(--cb-text)]">
                  {totalChannels.toLocaleString()}
                </strong>{' '}
                条通道
              </span>
              <span>
                可调度 <strong className="font-semibold text-[var(--cb-up)]">{readyCount}</strong>
              </span>
              {blockedCount > 0 && (
                <span>
                  无可用通道{' '}
                  <strong className="font-semibold text-[var(--cb-down)]">{blockedCount}</strong>
                </span>
              )}
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            variant="secondary"
            size="sm"
            onClick={() => {
              downloadJson('metapi-routes', state.routes);
              toast.success(`已导出 ${state.routes.length} 条路由配置`);
            }}
          >
            <Download />
            导出配置
          </Button>
          <Button type="button" size="sm" onClick={openCreate}>
            <Plus />
            新建路由
          </Button>
        </div>
      </div>

      <RouteMaintenance selected={validSelectedIds} />
      {/* 从模型广场带入的模型范围提示条 */}
      {modelParam && !createFlag && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-2xl bg-[var(--cb-primary-soft)] px-4 py-2.5 text-xs text-[var(--cb-primary-ink)]">
          <span className="flex items-center gap-2">
            <BrandAvatar model={modelParam} size={16} />
            仅显示匹配模型 <strong translate="no" className="font-mono font-semibold">{modelParam}</strong>{' '}
            的路由规则
          </span>
          <Button type="button" size="xs" variant="ghost" onClick={() => setParams({})}>
            <X />
            查看全部路由
          </Button>
        </div>
      )}

      {/* 工具栏：搜索 + 排序 */}
      <div className="flex flex-wrap items-center gap-2.5">
        <SearchField
          value={query}
          onValueChange={setQuery}
          placeholder="搜索路由名称、模型规则、上游连接或站点…"
          showCancel="never"
          className="min-w-60 flex-1"
        />

        <div className="flex items-center gap-1.5 max-sm:w-full">
          <Select value={sort} onValueChange={(v) => setSort(v as RouteSort)}>
            <SelectTrigger aria-label="排序依据" className="w-40 max-sm:flex-1">
              <SelectValue />
            </SelectTrigger>
            <SelectContent align="end">
              <SelectItem value="channels">按通道数</SelectItem>
              <SelectItem value="eligible">按可用通道数</SelectItem>
              <SelectItem value="name">按路由名称</SelectItem>
              <SelectItem value="state">按启用状态</SelectItem>
            </SelectContent>
          </Select>

          <Tooltip>
            <TooltipTrigger asChild>
              <Button
                type="button"
                variant="secondary"
                size="icon"
                aria-label={dir === 'asc' ? '当前升序，点击切换降序' : '当前降序，点击切换升序'}
                onClick={() => setDir((d) => (d === 'asc' ? 'desc' : 'asc'))}
              >
                {dir === 'asc' ? <ArrowUpNarrowWide /> : <ArrowDownWideNarrow />}
              </Button>
            </TooltipTrigger>
            <TooltipContent>{dir === 'asc' ? '当前升序' : '当前降序'}</TooltipContent>
          </Tooltip>
        </div>
      </div>

      {/* 1.4.0 分行芯片筛选条 */}
      <FacetFilterBar
        groups={filterGroups}
        total={filtered.length}
        totalAll={state.routes.length}
        onReset={() => {
          setStatusFilter(null);
          setBrandFilter(null);
          setStrategyFilter(null);
          setSiteFilter(null);
        }}
      />

      {/* 批量操作栏 */}
      {validSelectedIds.length > 0 && (
        <div
          role="region"
          aria-label="批量操作"
          className="cb-float flex flex-wrap items-center gap-2 rounded-[20px] px-4 py-2.5"
        >
          <Badge variant="tinted" className="tabular-nums">
            已选 {validSelectedIds.length} 条路由
          </Badge>
          <div className="flex flex-wrap items-center gap-1.5">
            <Button
              type="button"
              size="xs"
              variant="secondary"
              onClick={() => {
                void mutate({
                  type: 'route.toggle',
                  ids: validSelectedIds,
                  enabled: true,
                });
              }}
            >
              <Play />
              批量启用
            </Button>
            <Button
              type="button"
              size="xs"
              variant="secondary"
              onClick={() => {
                void mutate({
                  type: 'route.toggle',
                  ids: validSelectedIds,
                  enabled: false,
                });
              }}
            >
              <Pause />
              批量停用
            </Button>

            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button type="button" size="xs" variant="secondary">
                  <Shuffle />
                  批量改策略
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="start">
                <DropdownMenuLabel>切换为调度策略</DropdownMenuLabel>
                {(Object.keys(STRATEGIES) as Strategy[]).map((key) => (
                  <DropdownMenuItem
                    key={key}
                    onSelect={() => {
                      void mutate({
                        type: 'route.batchStrategy',
                        ids: validSelectedIds,
                        strategy: key,
                      });
                    }}
                  >
                    {STRATEGIES[key].label}
                  </DropdownMenuItem>
                ))}
              </DropdownMenuContent>
            </DropdownMenu>

            <Button
              type="button"
              size="xs"
              variant="secondary"
              onClick={() => {
                const picked = state.routes.filter((r) => validSelectedIds.includes(r.id));
                downloadJson('metapi-routes-selected', picked);
                toast.success(`已导出 ${picked.length} 条路由`);
              }}
            >
              <Download />
              导出所选
            </Button>
            <Button
              type="button"
              size="xs"
              variant="destructive"
              onClick={() => setPendingDelete(validSelectedIds)}
            >
              <Trash2 />
              删除
            </Button>
          </div>

          <Button
            type="button"
            size="xs"
            variant="ghost"
            className="ms-auto"
            onClick={() => setSelectedIds(new Set())}
          >
            取消选择
          </Button>
        </div>
      )}

      {/* 1.4.0 可展开路由列表 */}
      {filtered.length === 0 ? (
        <Card material="regular" elevation="flat">
          <Empty>
            <PiMascot state="warning" size={68} />
            <EmptyHeader>
              <EmptyTitle>没有匹配的路由规则</EmptyTitle>
              <EmptyDescription>尝试清除筛选条件，或为目标模型新建一条调度路由。</EmptyDescription>
            </EmptyHeader>
            <div className="flex flex-wrap gap-2">
              <Button type="button" variant="secondary" onClick={resetAllFilters}>
                清除筛选
              </Button>
              <Button type="button" onClick={openCreate}>
                <Plus />
                新建路由
              </Button>
            </div>
          </Empty>
        </Card>
      ) : (
        <Card material="thick" elevation="flat" className="gap-0 overflow-hidden py-0">
          {/* 表头 */}
          <div className="grid grid-cols-[2.25rem_minmax(0,1fr)_auto] items-center gap-3 border-b border-[var(--cb-line)] bg-[var(--cb-surface-2)] px-4 py-2.5 text-xs font-semibold text-[var(--cb-muted)] lg:grid-cols-[2.25rem_minmax(0,1.8fr)_7.5rem_6rem_6.5rem_4.25rem_4.5rem]">
            <div className="flex items-center justify-center">
              <Checkbox
                aria-label="全选当前页路由"
                checked={allPageSelected ? true : somePageSelected ? 'indeterminate' : false}
                onCheckedChange={(v) => togglePageAll(v === true)}
              />
            </div>
            <span>路由 / 匹配模型</span>
            <span className="hidden lg:inline">通道与站点</span>
            <span className="hidden lg:inline">策略</span>
            <span className="hidden lg:inline">状态</span>
            <span className="hidden text-center lg:inline">启用</span>
            <span className="text-end">操作</span>
          </div>

          {/* 路由条目 */}
          <div className="divide-y divide-separator">
            {pageItems.map(({ route, sites, eligibleCount, availability }) => (
              <RouteRow
                key={route.id}
                route={route}
                sites={sites}
                eligibleCount={eligibleCount}
                availability={availability}
                isOpen={expandedId === route.id}
                isSelected={selectedIds.has(route.id)}
                setExpandedId={setExpandedId}
                toggleSelect={toggleSelect}
                openEditor={openEditor}
                setPendingDelete={setPendingDelete}
              />
            ))}
          </div>
        </Card>
      )}

      {/* 分页 */}
      <PaginationBar
        page={safePage}
        pageCount={pageCount}
        pageSize={pageSize}
        total={filtered.length}
        pageSizeOptions={[15, 25, 50, 100]}
        onPageChange={setPage}
        onPageSizeChange={setPageSize}
      />

      {/* 右侧路由编辑器 / 模拟器 */}
      {editingRoute && (
        <Suspense
          fallback={
            <p role="status" className="text-sm text-muted-foreground">
              正在载入详情…
            </p>
          }
        >
          <RouteInspector
            key={`${editingRoute.id}-${inspectorTab}`}
            initial={editingRoute}
            create={createFlag}
            defaultTab={inspectorTab}
            onClose={closeEditor}
          />
        </Suspense>
      )}

      {/* 删除确认 */}
      <AlertDialog
        open={pendingDelete.length > 0}
        onOpenChange={(open) => !open && setPendingDelete([])}
      >
        <AlertDialogContent className="gap-3.5 ring-1 ring-warning/35 data-[size=default]:sm:max-w-[26rem]">
          <AlertDialogHeader>
            <div className="flex items-center gap-3.5">
              <PiMascot state="warning" size={44} />
              <div className="min-w-0 flex-1 space-y-1">
                <AlertDialogTitle className="text-base">
                  删除 {pendingDelete.length} 条路由规则？
                </AlertDialogTitle>
                <AlertDialogDescription className="text-xs leading-relaxed">
                  将同时移除这些规则下的通道配置，不会影响上游连接与模型目录。
                </AlertDialogDescription>
              </div>
            </div>
          </AlertDialogHeader>
          <AlertDialogFooter className="pt-1">
            <AlertDialogCancel size="sm">取消</AlertDialogCancel>
            <AlertDialogAction
              size="sm"
              variant="destructive"
              onClick={() => {
                void mutate({ type: 'route.delete', ids: pendingDelete });
                setSelectedIds((prev) => {
                  const next = new Set(prev);
                  pendingDelete.forEach((id) => next.delete(id));
                  return next;
                });

                setPendingDelete([]);
              }}
            >
              确认删除
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

export default RoutesPage;
