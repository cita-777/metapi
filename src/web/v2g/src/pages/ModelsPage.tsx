import { lazy, useCallback, useMemo } from 'react';
import { Link } from 'react-router-dom';
import { Ellipsis, RefreshCw } from 'lucide-react';
import { Button } from '@/components/ui/button';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/overlays';
import { useDrawerAddress, useFilters } from '@/components/shared/address';
import { Drawers } from '@/components/shared/Drawers';
import { FacetFilter } from '@/components/shared/FacetFilter';
import { TileWall } from '@/components/shared/Ledger';
import { EmptyMessage, PageHeading, listStatus } from '@/components/shared/ManagementUi';
import { brandKeyOf, buildBrandFacets } from '@/lib/modelPresentation';
import { ResourceFeedback } from './management/ResourceFeedback';
import { BrandPanel } from './models/BrandPanel';
import { ModelTile } from './models/ModelTile';
import { endpointLabel } from './models/modelAccess';
import { useModelsResources, type ModelView } from './models/useModelsResources';
import { addConnectionPath } from './management/siteSetup';
import { readModels } from './operations/readModels';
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

const FILTERS = {
  view: ['all', 'unavailable', 'unrouted'],
  brand: null,
  site: null,
  access: [null, 'usable', 'routed', 'unconnected'],
  endpoint: null,
} as const;
type View = (typeof FILTERS.view)[number];

/** 没有数值的始终排在最后。 */
function compareNullable(left: number | null, right: number | null, direction: 1 | -1 = 1): number {
  if (left === null || right === null) return Number(left === null) - Number(right === null);
  return (left - right) * direction;
}

export function ModelsPage() {
  const filters = useFilters(FILTERS);
  const { view, brand, site, access, endpoint } = filters.values;
  const order = useFilters({ sort: SORTS.map((item) => item.value) });
  const { sort } = order.values;

  const { params, isOpen, open, close } = useDrawerAddress(['inspect']);
  const inspected = isOpen ? params.get('inspect') : null;
  const resources = useModelsResources({ view: filters.place, inspected });
  const { models, modelById, modelAccess, routesByModelId, resource } = resources;
  const maintenance = useOperationsAction({ floating: true });
  const inspectedModel = inspected === null ? undefined : modelById.get(inspected);
  const openInspector = useCallback((id: string) => open({ inspect: id }), [open]);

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
  const canCall = useCallback((m: ModelView) => (modelAccess.get(m.id)?.activeCount ?? 0) > 0, [modelAccess]);
  const callable = useMemo(() => models.filter(canCall).length, [models, canCall]);
  /** 与上方的分段互补：分段列出要处理的，这里选能用的。成员按拨动之前算，数量按现在算。 */
  const accessFilters = useMemo(() => {
    const routed = (m: ModelView) => Boolean(routesByModelId.get(m.id)?.length);
    const unconnected = (m: ModelView) => !modelAccess.has(m.id);
    return {
      usable: { label: '有可用连接', test: (m: ModelView) => modelAccess.get(m.id)?.usable === true, count: callable },
      routed: { label: '已有路由', test: routed, count: models.filter(routed).length },
      unconnected: { label: '没有连接', test: unconnected, count: models.filter(unconnected).length },
    };
  }, [models, callable, modelAccess, routesByModelId]);
  const accessItems = useMemo(
    () =>
      Object.entries(accessFilters)
        .map(([key, { label, count }]) => ({ key, label, count }))
        .filter((item) => item.count > 0),
    [accessFilters],
  );

  const scoped = useMemo(
    () =>
      models
        .filter(
          (m) =>
            (!brand || brandKeyOf(m.id) === brand) &&
            (!site || modelAccess.get(m.id)?.sites.has(site)) &&
            (!endpoint || m.detail.supportedEndpointTypes.includes(endpoint)) &&
            (!access || accessFilters[access].test(m)),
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
  const views: Record<View, ModelView[]> = {
    all: scoped,
    unavailable: scoped.filter((m) => !accessFilters.usable.test(m)),
    unrouted: scoped.filter((m) => !accessFilters.routed.test(m)),
  };
  const refreshCatalog = () =>
    maintenance.run(
      async (options, say, wait) => {
        const { meta } = await api.getModelsMarketplace({ refresh: true, scope: 'known' }, options);
        return readModels(meta.refreshJobId, options, say, wait);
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
      <ResourceFeedback error={resource.error} retry={() => void resource.reload()} />
      <BrandPanel
        brands={brandItems}
        usable={callable}
        total={models.length}
        value={brand}
        onChange={filters.setter('brand')}
      />
      <TileWall
        label="模型"
        rows={views[view]}
        nameOf={(m) => m.id}
        className="grid-cols-2 gap-3 @3xl/wall:grid-cols-3 @5xl/wall:grid-cols-4"
        status={listStatus(resource)}
        hasFilters={filters.narrowed}
        onClearFilters={filters.clear}
        searchText={(m) => `${m.id} ${m.provider}`}
        views={{
          label: '模型状态',
          value: view,
          onChange: filters.setter('view'),
          items: [
            { id: 'all', label: '全部', count: views.all.length },
            { id: 'unavailable', label: '没有可用连接', count: scoped.filter((m) => !canCall(m)).length },
            { id: 'unrouted', label: '没有路由', count: views.unrouted.length },
          ],
        }}
        filters={
          models.length > 0 && (
            <FacetFilter
              groups={[
                {
                  id: 'brand',
                  label: '品牌',
                  items: brandItems,
                  value: brand,
                  onChange: filters.setter('brand'),
                  initialLimit: 12,
                },
                { id: 'site', label: '站点', items: siteItems, value: site, onChange: filters.setter('site') },
                { id: 'access', label: '状态', items: accessItems, value: access, onChange: filters.setter('access') },
                {
                  id: 'endpoint',
                  label: '接口',
                  items: endpointItems,
                  value: endpoint,
                  onChange: filters.setter('endpoint'),
                },
              ]}
              sort={{ value: sort, onChange: order.setter('sort'), items: [...SORTS] }}
            />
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
          <ModelTile
            model={m}
            connections={modelAccess.get(m.id)?.connections}
            open={m.id === inspectedModel?.id}
            onOpen={openInspector}
          />
        )}
      />
      <Drawers>
        {inspectedModel && (
          <ModelInspector
            key={inspectedModel.id}
            model={inspectedModel}
            resources={resources}
            onClose={close}
          />
        )}
      </Drawers>
    </div>
  );
}

export default ModelsPage;
