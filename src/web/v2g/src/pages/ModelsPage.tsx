import { formatMessage, useI18n } from '../../../i18n';
import { formatEntityCount } from '../../../domain/displayText';
import {
  lazy,
  Suspense,
  useDeferredValue,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import {
  ArrowDownWideNarrow,
  ArrowUpNarrowWide,
  Check,
  ChevronDown,
  Copy,
  GitBranch,
  LayoutGrid,
  List,
  PanelRightOpen,
  Plus,
} from 'lucide-react';
import { toast } from '@/components/ui/toast';
import { Badge } from '@/components/ui/primitives';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/primitives';
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/controls';
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from '@/components/ui/primitives';
import { SearchField } from '@/components/ui/controls';
import { SegmentedControl, SegmentedControlItem } from '@/components/ui/controls';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/controls';
import { Separator } from '@/components/ui/controls';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/primitives';
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/overlays';
import { BrandAvatar } from '@/components/shared/BrandAvatar';
import { FacetFilterBar, type FacetGroupConfig } from '@/components/shared/FacetFilterBar';
import { PaginationBar } from '@/components/shared/PaginationBar';
import { PiButton, PiMascot, type PiState } from '@/components/shared/PiMascot';
import { CorbelRiseTitle } from '@/components/ui/corbel-dashboard';
const ModelInspector = lazy(() =>
  import('@/pages/models/ModelInspector').then((m) => ({
    default: m.ModelInspector,
  })),
);
import { brandKeyOf, buildBrandFacets, formatPrice, siteColor } from '@/lib/modelPresentation';
import { STATUS_META } from '@/types';
import { useModelsResources } from './models/useModelsResources';
import { cn } from '@/lib/utils';

type ModelSort = 'access' | 'sites' | 'routes' | 'name' | 'price';
type ModelView = 'card' | 'list';

export function ModelsPage() {
  const { t } = useI18n();
  const resources = useModelsResources();
  const {
    connections,
    toggleAccounts,
    models,
    modelById,
    modelAccess,
    routesByModelId,
    resource,
    saving,
  } = resources;
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();

  const [query, setQuery] = useState(() => params.get('q') ?? '');
  const deferredQuery = useDeferredValue(query);
  const [brand, setBrand] = useState<string | null>(null);
  const [site, setSite] = useState<string | null>(null);
  const [accessFilter, setAccessFilter] = useState<string | null>(null);
  const [sort, setSort] = useState<ModelSort>('access');
  const [dir, setDir] = useState<'asc' | 'desc'>('desc');
  const [view, setView] = useState<ModelView>('card');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(24);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(
    () => () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    },
    [],
  );

  const inspectId = params.get('inspect');
  const inspectedModel = inspectId ? modelById.get(inspectId) : undefined;

  const openInspector = useCallback(
    (id: string) => {
      const next = new URLSearchParams(params);
      next.set('inspect', id);
      setParams(next);
    },
    [params, setParams],
  );
  const closeInspector = () => {
    const next = new URLSearchParams(params);
    next.delete('inspect');
    setParams(next);
  };

  const brandItems = useMemo(() => buildBrandFacets(models.map((m) => m.id)), [models]);

  const siteItems = useMemo(() => {
    const counts = new Map<string, number>();
    for (const entry of modelAccess.values()) {
      for (const s of entry.sites) counts.set(s, (counts.get(s) ?? 0) + 1);
    }
    return [...counts.entries()]
      .sort((a, b) => b[1] - a[1])
      .map(([id, count]) => {
        const connection = [...modelAccess.values()]
          .flatMap((access) => access.connections)
          .find((item) => item.siteId === id);
        const label = connection?.site ?? id;
        return { key: id, label: `${label} #${id}`, translate: false, count, siteAccent: siteColor(label) };
      });
  }, [modelAccess]);

  const accessItems = useMemo(() => {
    let linked = 0;
    let live = 0;
    let unlinked = 0;
    let routed = 0;
    for (const m of models) {
      const entry = modelAccess.get(m.id);
      if (!entry) unlinked += 1;
      else {
        linked += 1;
        if (entry.activeCount > 0) live += 1;
      }
      if ((routesByModelId.get(m.id)?.length ?? 0) > 0) routed += 1;
    }
    return [
      { key: 'linked', label: '已接入', count: linked },
      { key: 'live', label: '有启用连接', count: live },
      { key: 'routed', label: '已配路由', count: routed },
      { key: 'none', label: '未接入', count: unlinked },
    ];
  }, [models, modelAccess, routesByModelId]);

  const filtered = useMemo(() => {
    const needle = deferredQuery.trim().toLowerCase();
    const out = models.filter((m) => {
      if (needle && !`${m.id} ${m.name} ${m.provider}`.toLowerCase().includes(needle)) {
        return false;
      }
      if (brand && brandKeyOf(m.id) !== brand) return false;
      const entry = modelAccess.get(m.id);
      if (site && !entry?.sites.has(site)) return false;
      if (accessFilter === 'linked' && !entry) return false;
      if (accessFilter === 'live' && !(entry && entry.activeCount > 0)) return false;
      if (accessFilter === 'routed' && !routesByModelId.get(m.id)?.length) return false;
      if (accessFilter === 'none' && entry) return false;
      return true;
    });

    const sign = dir === 'asc' ? 1 : -1;
    const score = (m: (typeof models)[number]) => {
      if (sort === 'name') return m.name.toLowerCase();
      if (sort === 'sites') return modelAccess.get(m.id)?.sites.size ?? 0;
      if (sort === 'routes') return routesByModelId.get(m.id)?.length ?? 0;
      if (sort === 'price') {
        return m.input ?? (dir === 'asc' ? Number.POSITIVE_INFINITY : Number.NEGATIVE_INFINITY);
      }
      return modelAccess.get(m.id)?.connections.length ?? 0;
    };
    return out.sort((a, b) => {
      const x = score(a);
      const y = score(b);
      if (x < y) return -1 * sign;
      if (x > y) return 1 * sign;
      return a.name.localeCompare(b.name);
    });
  }, [models, deferredQuery, brand, site, accessFilter, sort, dir, modelAccess, routesByModelId]);

  // 筛选或视图变更时回到第一页
  useEffect(() => {
    setPage(1);
  }, [query, brand, site, accessFilter, sort, dir, pageSize]);

  const pageCount = Math.max(1, Math.ceil(filtered.length / pageSize));
  const safePage = Math.min(page, pageCount);
  useEffect(() => {
    if (page > pageCount) setPage(pageCount);
  }, [page, pageCount]);
  const pageItems = useMemo(
    () => filtered.slice((safePage - 1) * pageSize, safePage * pageSize),
    [filtered, safePage, pageSize],
  );

  const scopeStats = useMemo(() => {
    const connSet = new Set<string>();
    const siteSet = new Set<string>();
    let routedCount = 0;
    for (const m of filtered) {
      const entry = modelAccess.get(m.id);
      if (entry) {
        entry.connections.forEach((c) => connSet.add(c.id));
        entry.sites.forEach((s) => siteSet.add(s));
      }
      if ((routesByModelId.get(m.id)?.length ?? 0) > 0) routedCount += 1;
    }
    return {
      connections: connSet.size,
      sites: siteSet.size,
      routed: routedCount,
    };
  }, [filtered, modelAccess, routesByModelId]);

  const resetFilters = useCallback(() => {
    setQuery('');
    setBrand(null);
    setSite(null);
    setAccessFilter(null);
    if (params.has('q')) {
      const next = new URLSearchParams(params);
      next.delete('q');
      setParams(next, { replace: true });
    }
  }, [params, setParams]);

  const copyModelId = useCallback(async (id: string) => {
    try {
      await navigator.clipboard.writeText(id);
    } catch {
      toast.error('未能访问剪贴板，请手动复制');
      return;
    }
    setCopiedId(id);
    toast.success(`已复制 ${id}`);
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
    }
    copyTimerRef.current = window.setTimeout(() => {
      setCopiedId((prev) => (prev === id ? null : prev));
      copyTimerRef.current = null;
    }, 1400);
  }, []);

  const filterGroups: FacetGroupConfig[] = [
    {
      id: 'brand',
      label: '品牌',
      items: brandItems,
      value: brand,
      onChange: setBrand,
      initialLimit: 12,
    },
    {
      id: 'site',
      label: '站点',
      items: siteItems,
      value: site,
      onChange: setSite,
      initialLimit: 10,
    },
    {
      id: 'access',
      label: '接入',
      items: accessItems,
      value: accessFilter,
      onChange: setAccessFilter,
    },
  ];

  const handleViewChange = (next: string) => {
    const v = next as ModelView;
    setView(v);
    setPageSize(v === 'card' ? 24 : 40);
  };

  const activeConnCount = useMemo(
    () => connections.filter((c) => c.status === 'ok').length,
    [connections],
  );
  const headerPiState: PiState =
    filtered.length === 0 ? 'warning' : activeConnCount > 0 ? 'success' : 'idle';
  const headerPiGreeting =
    filtered.length === 0
      ? '换个筛选词试试～'
      : activeConnCount > 0
        ? formatMessage('{connections}在线', { connections: formatEntityCount(activeConnCount, 'connection', t) }, t)
        : formatMessage('已收录 {models}', { models: formatEntityCount(models.length, 'model', t) }, t);

  const collection = useMemo(
    () =>
      filtered.length === 0 ? (
        <Card material="regular" elevation="flat">
          <Empty>
            <PiMascot state="warning" size={68} />
            <EmptyHeader>
              <EmptyTitle>没有匹配的模型</EmptyTitle>
              <EmptyDescription>尝试放宽筛选条件，或更换搜索关键词。</EmptyDescription>
            </EmptyHeader>
            <Button type="button" variant="secondary" onClick={resetFilters}>
              清空筛选与搜索
            </Button>
          </Empty>
        </Card>
      ) : view === 'card' ? (
        /* 卡片视图：Corbel 卡片 + 平滑 Collapsible 展开 */
        <div className="grid grid-cols-1 items-start gap-3.5 lg:grid-cols-2 xl:grid-cols-3">
          {pageItems.map((m) => {
            const access = modelAccess.get(m.id);
            const connCount = access?.connections.length ?? 0;
            const siteCount = access?.sites.size ?? 0;
            const liveCount = access?.activeCount ?? 0;
            const exactRoutes = routesByModelId.get(m.id) ?? [];
            const isOpen = expandedId === m.id;
            const isSelected = inspectId === m.id;

            return (
              <Card
                key={m.id}
                material="solid"
                size="sm"
                elevation={isOpen || isSelected ? 'raised' : 'flat'}
                className={cn(
                  'gap-0 py-0 transition-[box-shadow,transform] duration-200',
                  isSelected && 'ring-2 ring-[var(--cb-primary)]/50',
                )}
              >
                <Collapsible
                  open={isOpen}
                  onOpenChange={(next) => setExpandedId(next ? m.id : null)}
                >
                  <div className="space-y-2.5 p-4">
                    <div className="flex items-center gap-2.5">
                      <CollapsibleTrigger asChild>
                        <button
                          type="button"
                          aria-expanded={isOpen}
                          className="glass-focus flex min-w-0 flex-1 cursor-pointer items-center gap-2.5 rounded-xl text-start"
                        >
                          <BrandAvatar model={m.id} size={36} framed />
                          <span
                            translate="no"
                            className="truncate text-sm leading-5 font-semibold text-[var(--cb-text)]"
                            title={m.id}
                          >
                            {m.name}
                          </span>
                        </button>
                      </CollapsibleTrigger>

                      <div className="flex shrink-0 items-center gap-0.5">
                        <Tooltip>
                          <TooltipTrigger asChild>
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon-xs"
                              aria-label={`复制模型 ID ${m.id}`}
                              onClick={() => copyModelId(m.id)}
                            >
                              {copiedId === m.id ? <Check className="text-success" /> : <Copy />}
                            </Button>
                          </TooltipTrigger>
                          <TooltipContent>复制模型 ID</TooltipContent>
                        </Tooltip>

                        <Tooltip>
                          <TooltipTrigger asChild>
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon-xs"
                              aria-label={`查看 ${m.name} 详情`}
                              onClick={() => openInspector(m.id)}
                            >
                              <PanelRightOpen />
                            </Button>
                          </TooltipTrigger>
                          <TooltipContent>侧边详情</TooltipContent>
                        </Tooltip>

                        <CollapsibleTrigger asChild>
                          <Button
                            type="button"
                            variant="ghost"
                            size="icon-xs"
                            aria-label={isOpen ? '收起接入详情' : '展开接入详情'}
                          >
                            <ChevronDown
                              className={cn(
                                'transition-transform duration-200',
                                isOpen && 'rotate-180',
                              )}
                            />
                          </Button>
                        </CollapsibleTrigger>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5 text-xs leading-5">
                      <span
                        className={cn(
                          'inline-flex items-center gap-1.5 tabular-nums',
                          connCount > 0 ? 'text-[var(--cb-text)]/85' : 'text-[var(--cb-muted)]',
                        )}
                        title={
                          connCount > 0
                            ? formatMessage('{connections} · {sites}（{count} 条已启用）', { connections: formatEntityCount(connCount, 'connection', t), sites: formatEntityCount(siteCount, 'site', t), count: liveCount }, t)
                            : '当前未接入任何连接'
                        }
                      >
                        <span
                          className={cn(
                            'size-1.5 shrink-0 rounded-full',
                            liveCount > 0
                              ? 'bg-success'
                              : connCount > 0
                                ? 'bg-muted-foreground/55'
                                : 'bg-muted-foreground/25',
                          )}
                        />
                        {connCount > 0 ? `${formatEntityCount(connCount, 'connection', t)} · ${formatEntityCount(siteCount, 'site', t)}` : '未接入'}
                      </span>
                      <Badge variant="secondary" className="h-5 px-2 text-xs leading-none">
                        {m.provider}
                      </Badge>
                      {exactRoutes.length > 0 && (
                        <Badge variant="tinted" className="h-5 px-2 text-xs leading-none">
                          <GitBranch className="size-2.5" />
                          {formatEntityCount(exactRoutes.reduce((sum, r) => sum + r.channelCount, 0), 'channel', t)}
                        </Badge>
                      )}
                    </div>
                  </div>

                  <CollapsibleContent>
                    {isOpen && (
                      <>
                        <Separator />
                        <div className="space-y-3 bg-[var(--cb-surface-2)] px-4 py-3.5">
                          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-[var(--cb-muted)] tabular-nums">
                            <span>
                              上下文{' '}
                              <strong className="font-semibold text-[var(--cb-text)]">
                                {m.ctx || '未记录'}
                              </strong>
                            </span>
                            <span>
                              输入{' '}
                              <strong className="font-semibold text-[var(--cb-text)]">
                                {formatPrice(m.input)}
                              </strong>
                            </span>
                            <span>
                              输出{' '}
                              <strong className="font-semibold text-[var(--cb-text)]">
                                {formatPrice(m.output)}
                              </strong>
                            </span>
                            {m.tags.map((tag) => (
                              <Badge key={tag} variant="outline" className="h-5 px-2 text-xs">
                                {tag}
                              </Badge>
                            ))}
                          </div>

                          {access && access.connections.length > 0 ? (
                            <div className="flex flex-wrap gap-1.5">
                              {access.connections.slice(0, 6).map((conn) => (
                                <Button size="xs" variant="secondary"
                                  key={conn.id}
                                  type="button"
                                  onClick={() => {
                                    const nextEnabled = conn.status !== 'ok';
                                    void toggleAccounts([conn.id], nextEnabled);
                                  }}
                                  disabled={saving}
                                  title="切换整个账号及其全部模型的启停状态"
                                  className="max-w-full"
                                >
                                  <span
                                    className={cn(
                                      'size-1.5 shrink-0 rounded-full',
                                      STATUS_META[conn.status].dotClass,
                                    )}
                                  />
                                  <span translate="no" className="truncate font-medium text-[var(--cb-text)]">
                                    {conn.name}
                                  </span>
                                  <span translate="no" className="truncate text-xs text-[var(--cb-faint)]">
                                    {conn.site}
                                  </span>
                                </Button>
                              ))}
                              {access.connections.length > 6 && (
                                <Button
                                  type="button"
                                  size="xs"
                                  variant="ghost"
                                  onClick={() => openInspector(m.id)}
                                  className="h-7 text-xs text-[var(--cb-primary-ink)]"
                                >
                                  +{access.connections.length - 6} 条
                                </Button>
                              )}
                            </div>
                          ) : (
                            <p className="text-xs text-[var(--cb-muted)]">暂无连接提供此模型。</p>
                          )}

                          <div className="flex flex-wrap items-center justify-between gap-2 pt-0.5">
                            <Button
                              type="button"
                              size="xs"
                              variant="secondary"
                              onClick={() => openInspector(m.id)}
                            >
                              查看全部详情
                            </Button>
                            <Button
                              type="button"
                              size="xs"
                              variant="tinted"
                              onClick={() => {
                                if (exactRoutes.length > 0) {
                                  navigate(
                                    `/routes?edit=${encodeURIComponent(exactRoutes[0]!.id)}`,
                                  );
                                } else {
                                  navigate(`/routes?create=1&model=${encodeURIComponent(m.id)}`);
                                }
                              }}
                            >
                              {exactRoutes.length > 0 ? (
                                <>
                                  <GitBranch />
                                  管理路由
                                </>
                              ) : (
                                <>
                                  <Plus />
                                  配置路由
                                </>
                              )}
                            </Button>
                          </div>
                        </div>
                      </>
                    )}
                  </CollapsibleContent>
                </Collapsible>
              </Card>
            );
          })}
        </div>
      ) : (
        /* 列表视图：紧凑表格容器 */
        <Card material="thick" elevation="flat" className="gap-0 py-0">
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>模型</TableHead>
                  <TableHead>厂商</TableHead>
                  <TableHead>接入情况</TableHead>
                  <TableHead>路由</TableHead>
                  <TableHead numeric>上下文</TableHead>
                  <TableHead numeric>输入 /M</TableHead>
                  <TableHead align="end">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {pageItems.map((m) => {
                  const access = modelAccess.get(m.id);
                  const connCount = access?.connections.length ?? 0;
                  const siteCount = access?.sites.size ?? 0;
                  const liveCount = access?.activeCount ?? 0;
                  const exactRoutes = routesByModelId.get(m.id) ?? [];
                  return (
                    <TableRow
                      key={m.id}
                      data-state={inspectId === m.id ? 'selected' : undefined}
                      onClick={() => openInspector(m.id)}
                      className="cursor-pointer"
                    >
                      <TableCell>
                        <div className="flex min-w-48 max-w-72 items-center gap-2.5 lg:max-w-96">
                          <BrandAvatar model={m.id} size={22} />
                          <div className="min-w-0">
                            <p translate="no" className="truncate font-medium" title={m.name}>
                              {m.name}
                            </p>
                            {m.name !== m.id && (
                              <p
                                translate="no"
                                className="truncate font-mono text-xs text-muted-foreground"
                                title={m.id}
                              >
                                {m.id}
                              </p>
                            )}
                          </div>
                        </div>
                      </TableCell>
                      <TableCell>
                        <Badge variant="secondary">{m.provider}</Badge>
                      </TableCell>
                      <TableCell>
                        <span className="inline-flex items-center gap-1.5 text-xs tabular-nums">
                          <span
                            className={cn(
                              'size-1.5 rounded-full',
                              liveCount > 0
                                ? 'bg-success'
                                : connCount > 0
                                  ? 'bg-muted-foreground/55'
                                  : 'bg-muted-foreground/25',
                            )}
                          />
                          {connCount > 0 ? `${formatEntityCount(connCount, 'connection', t)} · ${formatEntityCount(siteCount, 'site', t)}` : '未接入'}
                        </span>
                      </TableCell>
                      <TableCell>
                        {exactRoutes.length > 0 ? (
                          <Badge variant="tinted">
                            {formatEntityCount(exactRoutes.reduce((sum, r) => sum + r.channelCount, 0), 'channel', t)}
                          </Badge>
                        ) : (
                          <span className="text-xs text-muted-foreground">—</span>
                        )}
                      </TableCell>
                      <TableCell numeric className="font-mono text-xs">
                        {m.ctx || '未记录'}
                      </TableCell>
                      <TableCell numeric className="font-mono text-xs">
                        {formatPrice(m.input)}
                      </TableCell>
                      <TableCell align="end" onClick={(e) => e.stopPropagation()}>
                        <div className="inline-flex items-center gap-1">
                          <Button
                            type="button"
                            variant="ghost"
                            size="icon-xs"
                            aria-label={`复制 ${m.id}`}
                            onClick={() => copyModelId(m.id)}
                          >
                            {copiedId === m.id ? <Check className="text-success" /> : <Copy />}
                          </Button>
                          <Button
                            type="button"
                            variant="ghost"
                            size="xs"
                            onClick={() => {
                              if (exactRoutes.length > 0) {
                                navigate(`/routes?edit=${encodeURIComponent(exactRoutes[0]!.id)}`);
                              } else {
                                navigate(`/routes?create=1&model=${encodeURIComponent(m.id)}`);
                              }
                            }}
                          >
                            {exactRoutes.length > 0 ? '路由' : '建路由'}
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      ),
    [
      t,
      filtered,
      view,
      pageItems,
      modelAccess,
      routesByModelId,
      expandedId,
      inspectId,
      copiedId,
      openInspector,
      copyModelId,
      resetFilters,
      toggleAccounts,
      saving,
      navigate,
    ],
  );

  return (
    <div className="space-y-4">
      {/* 页头 + 范围摘要 */}
      <div className="flex flex-wrap items-end justify-between gap-4 pb-0.5">
        <div className="flex items-center gap-3.5">
          <PiButton
            state={headerPiState}
            size={48}
            bubbleSide="right"
            label="模型广场吉祥物 π"
            greeting={headerPiGreeting}
          />
          <div className="space-y-1.5">
            <CorbelRiseTitle text="模型广场" />
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-[var(--cb-muted)] tabular-nums">
              <span>
                当前范围{' '}
                <strong className="font-semibold text-[var(--cb-text)]">
                  {formatEntityCount(filtered.length, 'model', t)}
                </strong>
              </span>
              <span>
                覆盖{' '}
                <strong className="font-semibold text-[var(--cb-text)]">
                  {formatEntityCount(scopeStats.connections, 'connection', t)}
                </strong>{' / '}
                <strong className="font-semibold text-[var(--cb-text)]">{formatEntityCount(scopeStats.sites, 'site', t)}</strong>
              </span>
              <span>
                已配路由{' '}
                <strong className="font-semibold text-[var(--cb-text)]">{formatEntityCount(scopeStats.routed, 'item', t)}</strong>
              </span>
              <span className="hidden sm:inline">· 按「接入」口径统计（含已停用连接）</span>
            </div>
          </div>
        </div>

        <SegmentedControl
          value={view}
          onValueChange={handleViewChange}
          size="sm"
          aria-label="切换模型视图"
        >
          <SegmentedControlItem value="card">
            <LayoutGrid className="size-3.5" />
            <span>卡片</span>
          </SegmentedControlItem>
          <SegmentedControlItem value="list">
            <List className="size-3.5" />
            <span>列表</span>
          </SegmentedControlItem>
        </SegmentedControl>
      </div>

      {/* 工具栏：搜索 + 排序 */}
      <div className="flex flex-wrap items-center gap-2.5">
        <SearchField
          value={query}
          onValueChange={setQuery}
          placeholder="搜索模型名称、ID 或厂商…"
          showCancel="never"
          className="min-w-60 flex-1"
        />

        <div className="flex items-center gap-1.5 max-sm:w-full">
          <Select value={sort} onValueChange={(v) => setSort(v as ModelSort)}>
            <SelectTrigger aria-label="排序依据" className="w-48 min-w-0 max-sm:flex-1">
              <SelectValue className="min-w-0 truncate" title={({ access: '按接入连接数', sites: '按覆盖站点数', routes: '按关联路由数', name: '按模型名称', price: '按输入价格' })[sort]} />
            </SelectTrigger>
            <SelectContent align="end">
              <SelectItem value="access">按接入连接数</SelectItem>
              <SelectItem value="sites">按覆盖站点数</SelectItem>
              <SelectItem value="routes">按关联路由数</SelectItem>
              <SelectItem value="name">按模型名称</SelectItem>
              <SelectItem value="price">按输入价格</SelectItem>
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
        totalAll={models.length}
        onReset={() => {
          setBrand(null);
          setSite(null);
          setAccessFilter(null);
        }}
      />

      {resource.loading && (
        <p role="status" className="text-sm text-muted-foreground">
          正在读取已知模型目录…
        </p>
      )}
      {resource.error && (
        <div role="alert" className="text-sm text-destructive">
          {resource.error.message}
          <Button variant="ghost" onClick={() => void resource.reload()}>
            重试
          </Button>
        </div>
      )}
      {!resource.loading && !resource.error && collection}

      {/* 分页 */}
      <PaginationBar
        page={safePage}
        pageCount={pageCount}
        pageSize={pageSize}
        total={filtered.length}
        pageSizeOptions={view === 'card' ? [12, 24, 48, 96] : [20, 40, 80, 120]}
        onPageChange={setPage}
        onPageSizeChange={setPageSize}
      />

      {/* 右侧模型详情抽屉 */}
      {inspectedModel && (
        <Suspense
          fallback={
            <p role="status" className="text-sm text-muted-foreground">
              正在载入详情…
            </p>
          }
        >
          <ModelInspector
            key={inspectedModel.id}
            model={inspectedModel}
            resources={resources}
            onClose={closeInspector}
          />
        </Suspense>
      )}
    </div>
  );
}

export default ModelsPage;
