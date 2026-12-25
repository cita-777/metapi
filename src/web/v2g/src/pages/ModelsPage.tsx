import { lazy, Suspense, useCallback, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { Ellipsis, RefreshCw } from 'lucide-react';
import { Button } from '@/components/ui/button';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/overlays';
import { FacetFilter, type FacetGroupConfig } from '@/components/shared/FacetFilter';
import { TileWall } from '@/components/shared/Ledger';
import { EmptyMessage, PageHeading, listStatus } from '@/components/shared/ManagementUi';
import { brandKeyOf, buildBrandFacets } from '@/lib/modelPresentation';
import { ResourceFeedback } from './management/ResourceFeedback';
import { BrandPanel } from './models/BrandPanel';
import { ModelTile } from './models/ModelTile';
import { endpointLabel } from './models/modelAccess';
import { useModelsResources, type ModelView } from './models/useModelsResources';
import { addConnectionPath } from './management/siteSetup';
import { api, useOperationsAction } from './operations/useOperations';

const ModelInspector = lazy(() =>
  import('@/pages/models/ModelInspector').then((m) => ({
    default: m.ModelInspector,
  })),
);

const SORTS = [
  { value: 'connections', label: '连接最多' },
  { value: 'sites', label: '站点最多' },
  { value: 'routes', label: '路由最多' },
  { value: 'fastest', label: '延迟最低' },
  { value: 'cheapest', label: '价格从低到高' },
  { value: 'priciest', label: '价格从高到低' },
  { value: 'name', label: '名称 A–Z' },
  { value: 'name-desc', label: '名称 Z–A' },
] as const;
type Sort = (typeof SORTS)[number]['value'];
type View = 'all' | 'unavailable' | 'unrouted';

/** 没有数值的始终排在最后。 */
function compareNullable(left: number | null, right: number | null, direction: 1 | -1 = 1): number {
  if (left === null || right === null) return Number(left === null) - Number(right === null);
  return (left - right) * direction;
}

export function ModelsPage() {
  const resources = useModelsResources();
  const { models, modelById, modelAccess, routesByModelId, resource } = resources;
  const [params, setParams] = useSearchParams();
  const [brand, setBrand] = useState<string | null>(null);
  const [site, setSite] = useState<string | null>(null);
  const maintenance = useOperationsAction();
  const [access, setAccess] = useState<string | null>(null);
  const [endpoint, setEndpoint] = useState<string | null>(null);
  const [view, setView] = useState<View>('all');
  const [sort, setSort] = useState<Sort>('connections');

  const inspectId = params.get('inspect');
  const inspectedModel = inspectId ? modelById.get(inspectId) : undefined;
  const openInspector = useCallback(
    (id: string) =>
      setParams((previous) => {
        const next = new URLSearchParams(previous);
        next.set('inspect', id);
        return next;
      }),
    [setParams],
  );
  const closeInspector = () => {
    const next = new URLSearchParams(params);
    next.delete('inspect');
    setParams(next);
  };

  const brandItems = useMemo(() => buildBrandFacets(models.map((m) => m.id)), [models]);
  const siteItems = useMemo(() => {
    const sites = new Map<string, { name: string; count: number }>();
    for (const access of modelAccess.values()) {
      for (const id of access.sites) {
        const name = access.connections.find((item) => item.siteId === id)?.site ?? id;
        sites.set(id, { name, count: (sites.get(id)?.count ?? 0) + 1 });
      }
    }
    const names = [...sites.values()].map((item) => item.name);
    return [...sites.entries()]
      .sort((a, b) => b[1].count - a[1].count)
      .map(([id, { name, count }]) => ({
        key: id,
        // 站点可以重名，重名时才需要编号区分。
        label: names.filter((item) => item === name).length > 1 ? `${name} #${id}` : name,
        translate: false,
        count,
      }));
  }, [modelAccess]);

  const endpointItems = useMemo(() => {
    const counts = new Map<string, number>();
    for (const model of models)
      for (const type of model.detail.supportedEndpointTypes) counts.set(type, (counts.get(type) ?? 0) + 1);
    return [...counts]
      .sort((left, right) => right[1] - left[1])
      .map(([key, count]) => ({ key, label: endpointLabel(key), translate: false, count }));
  }, [models]);
  /** 与上方的分段互补：分段列出要处理的，这里选能用的。 */
  const accessFilters = useMemo(
    () => ({
      usable: { label: '有可用连接', test: (m: ModelView) => (modelAccess.get(m.id)?.activeCount ?? 0) > 0 },
      routed: { label: '已有路由', test: (m: ModelView) => Boolean(routesByModelId.get(m.id)?.length) },
      unconnected: { label: '没有连接', test: (m: ModelView) => !modelAccess.has(m.id) },
    }),
    [modelAccess, routesByModelId],
  );
  const accessItems = useMemo(
    () =>
      Object.entries(accessFilters)
        .map(([key, { label, test }]) => ({ key, label, count: models.filter(test).length }))
        .filter((item) => item.count > 0),
    [accessFilters, models],
  );

  const scoped = useMemo(
    () =>
      models
        .filter(
          (m) =>
            (!brand || brandKeyOf(m.id) === brand) &&
            (!site || modelAccess.get(m.id)?.sites.has(site)) &&
            (!endpoint || m.detail.supportedEndpointTypes.includes(endpoint)) &&
            (!access || accessFilters[access as keyof typeof accessFilters].test(m)),
        )
        .sort((a, b) => {
          const byName = a.name.localeCompare(b.name);
          const most = (count: (m: ModelView) => number) => count(b) - count(a) || byName;
          switch (sort) {
            case 'connections':
              return most((m) => modelAccess.get(m.id)?.connections.length ?? 0);
            case 'sites':
              return most((m) => modelAccess.get(m.id)?.sites.size ?? 0);
            case 'routes':
              return most((m) => routesByModelId.get(m.id)?.length ?? 0);
            case 'fastest':
              return compareNullable(a.detail.avgLatency, b.detail.avgLatency) || byName;
            case 'cheapest':
              return compareNullable(a.input, b.input) || byName;
            case 'priciest':
              return compareNullable(a.input, b.input, -1) || byName;
            case 'name-desc':
              return -byName;
            default:
              return byName;
          }
        }),
    [models, brand, site, endpoint, access, accessFilters, sort, modelAccess, routesByModelId],
  );
  const usable = (m: ModelView) => (modelAccess.get(m.id)?.activeCount ?? 0) > 0;
  const views: Record<View, ModelView[]> = {
    all: scoped,
    unavailable: scoped.filter((m) => !usable(m)),
    unrouted: scoped.filter((m) => !routesByModelId.get(m.id)?.length),
  };
  const groups: FacetGroupConfig[] = [
    { id: 'brand', label: '品牌', items: brandItems, value: brand, onChange: setBrand, initialLimit: 12 },
    { id: 'site', label: '站点', items: siteItems, value: site, onChange: setSite },
    { id: 'access', label: '状态', items: accessItems, value: access, onChange: setAccess },
    { id: 'endpoint', label: '接口', items: endpointItems, value: endpoint, onChange: setEndpoint },
  ];
  const refreshCatalog = () =>
    maintenance.run(
      async (options) => {
        const { meta } = await api.getModelsMarketplace({ refresh: true, scope: 'known' }, options);
        return { jobId: meta.refreshJobId };
      },
      ['models', 'routes', 'accounts', 'tokens'],
      '模型已更新',
    );

  return (
    <div className="space-y-5" aria-busy={resource.loading || maintenance.busy}>
      <PageHeading
        title="模型广场"
        count={resource.data ? models.length : undefined}
        action={
          models.length > 0 && (
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button size="icon-sm" variant="ghost" aria-label="更多操作" disabled={maintenance.busy}>
                  <Ellipsis />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end">
                <DropdownMenuItem onSelect={() => void refreshCatalog()}>
                  <RefreshCw />
                  重新读取所有连接的模型
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          )
        }
      />
      <ResourceFeedback
        error={resource.error ?? maintenance.error}
        notice={maintenance.notice}
        retry={() => void resource.reload()}
      />
      <BrandPanel
        brands={brandItems}
        usable={models.filter(usable).length}
        total={models.length}
        value={brand}
        onChange={setBrand}
      />
      <TileWall
        label="模型"
        rows={views[view]}
        nameOf={(m) => m.id}
        className="grid-cols-2 gap-3 @3xl/wall:grid-cols-3 @5xl/wall:grid-cols-4"
        status={listStatus(resource)}
        initialQuery={params.get('q') ?? ''}
        hasFilters={view !== 'all' || groups.some((group) => group.value !== null)}
        resetKey={[...groups.map((group) => group.value), sort].join()}
        onClearFilters={() => {
          setView('all');
          groups.forEach((group) => group.onChange(null));
        }}
        searchText={(m) => `${m.id} ${m.provider}`}
        views={{
          label: '模型状态',
          value: view,
          onChange: setView,
          items: [
            { id: 'all', label: '全部', count: views.all.length },
            { id: 'unavailable', label: '没有可用连接', count: views.unavailable.length },
            { id: 'unrouted', label: '没有路由', count: views.unrouted.length },
          ],
        }}
        filters={
          models.length > 0 && (
            <FacetFilter groups={groups} sort={{ value: sort, onChange: setSort, items: [...SORTS] }} />
          )
        }
        empty={
          <EmptyMessage
            title="还没有模型"
            action={
              <Button asChild>
                <Link to={addConnectionPath()}>添加连接</Link>
              </Button>
            }
          />
        }
        tile={(m) => (
          <ModelTile model={m} connections={modelAccess.get(m.id)?.connections} onOpen={openInspector} />
        )}
      />
      {inspectedModel && (
        <Suspense fallback={null}>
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
