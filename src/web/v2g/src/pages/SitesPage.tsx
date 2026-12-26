import { lazy, Suspense, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Activity,
  CalendarCheck,
  Download,
  ExternalLink,
  Globe,
  GlobeOff,
  Pencil,
  Pin,
  PinOff,
  Plus,
  Power,
  Trash2,
} from 'lucide-react';
import { FacetFilter } from '@/components/shared/FacetFilter';
import { useSearchable } from '@/components/shared/useSearchable';
import { TileWall } from '@/components/shared/Ledger';
import {
  ConfirmButton,
  CreateButton,
  EmptyMessage,
  listStatus,
  PageHeading,
} from '@/components/shared/ManagementUi';
import { RowMenu, type RowAction } from '@/components/shared/RowMenu';
import { Button } from '@/components/ui/button';
import { Switch } from '@/components/ui/controls';
import { useSidebar } from '@/components/ui/sidebar';
import { ConnectionPanel } from './management/ConnectionPanel';
import {
  connectionKind,
  connectionLabel,
  connectionProblem,
  connectionState,
  needsCredentialRepair,
} from './management/connectionState';
import { ResourceFeedback } from './management/ResourceFeedback';
import {
  api,
  commandResult,
  useAccounts,
  useSites,
  type ManagementAccount,
  type ManagementSite,
} from './management/resourceQueries';
import { connectionKey, connectionText, SiteCard } from './management/SiteCard';
import { addConnectionPath, ordinarySites, platformLabel, requiresOAuth, subscriptionTarget } from './management/siteSetup';
import {
  CONNECTION_DOMAINS,
  failedItemsOf,
  setConnectionsEnabled,
  useConnectionActions,
} from './management/useConnectionActions';
import { useEditorParams } from './management/useEditorParams';

const SiteEditor = lazy(() =>
  import('./management/SiteEditor').then((module) => ({ default: module.SiteEditor })),
);
const ConnectionEditor = lazy(() =>
  import('./management/ConnectionEditor').then((module) => ({ default: module.ConnectionEditor })),
);

const ModelTest = lazy(() =>
  import('./management/ModelTest').then((module) => ({ default: module.ModelTest })),
);

type View = 'all' | 'attention' | 'unlinked' | 'disabled';

const SORTS = [
  { value: 'custom', label: '默认顺序' },
  { value: 'balance-desc', label: '余额最多' },
  { value: 'balance-asc', label: '余额最少' },
] as const;
type Sort = (typeof SORTS)[number]['value'];

/** 数出每个选项有多少条，没有的选项不列出来。 */
function facetsOf(values: readonly string[], label: (value: string) => string, translate = true) {
  const counts = new Map<string, number>();
  for (const value of values) counts.set(value, (counts.get(value) ?? 0) + 1);
  return [...counts]
    .sort((left, right) => right[1] - left[1])
    .map(([key, count]) => ({ key, label: label(key), count, translate }));
}

const openPage = (url: string) => window.open(url, '_blank', 'noopener,noreferrer');

const byOrder = <T extends { id: number; isPinned: boolean; sortOrder: number }>(left: T, right: T) =>
  Number(right.isPinned) - Number(left.isPinned) || left.sortOrder - right.sortOrder || left.id - right.id;

function exportSites(sites: readonly ManagementSite[]) {
  const publicSites = sites.map(({ oauthProvider: _provider, oauthAccountCount: _count, ...site }) => site);
  const url = URL.createObjectURL(new Blob([JSON.stringify(publicSites, null, 2)], { type: 'application/json' }));
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = 'metapi-sites.json';
  anchor.click();
  URL.revokeObjectURL(url);
}

/** 站点和它们的连接。一张卡片是一个站点，连接直接列在卡片里。 */
export default function SitesPage() {
  const navigate = useNavigate();
  const { isNarrow } = useSidebar();
  const resource = useSites();
  const connections = useAccounts();
  const allSites = resource.data ?? [];
  const allAccounts = connections.data?.accounts ?? [];
  const ready = Boolean(resource.data && connections.data);
  const { sites, accounts, accountsOf, sharedSiteIds } = ordinarySites(
    ready ? allSites : [],
    [...allAccounts].sort(byOrder),
  );
  const editableSites = sites.filter((site) => !sharedSiteIds.has(site.id));
  const siteEditor = useEditorParams(editableSites, ['edit', 'focusSiteId'], 'create', ['from']);
  const connectionEditor = useEditorParams(accounts, ['connection'], 'connect', ['from']);
  const redirect = ready ? subscriptionTarget(siteEditor.params, allSites, allAccounts) : null;
  useEffect(() => {
    if (redirect) void navigate(redirect, { replace: true });
  }, [redirect, navigate]);
  const ops = useConnectionActions({ onEdit: connectionEditor.open, sharedSiteIds });
  const { action } = ops;
  const fromDashboard = siteEditor.params.get('from') === 'dashboard';
  const editorOpen = siteEditor.target !== undefined || connectionEditor.target !== undefined;
  useEffect(() => {
    if (editorOpen) action.clearError();
  }, [editorOpen, action.clearError]);
  const [view, setView] = useState<View>('all');
  const [platform, setPlatform] = useState<string | null>(null);
  const [kind, setKind] = useState<string | null>(null);
  const [state, setState] = useState<string | null>(null);
  const [sort, setSort] = useState<Sort>('custom');
  const [testing, setTesting] = useState<ManagementSite | null>(null);
  const siteId = siteEditor.params.get('siteId');

  // 没有普通连接的站点排在后面。
  sites.sort(
    (left, right) =>
      Number(right.isPinned) - Number(left.isPinned) ||
      Number(left.accountCount === 0) - Number(right.accountCount === 0) ||
      (sort === 'custom' ? 0 : (left.totalBalance - right.totalBalance) * (sort === 'balance-asc' ? 1 : -1)) ||
      byOrder(left, right),
  );
  const views: Record<View, ManagementSite[]> = {
    all: sites,
    attention: sites.filter(
      (site) =>
        site.status === 'active' && accountsOf.get(site.id)?.some((account) => connectionProblem(account)),
    ),
    unlinked: sites.filter((site) => site.accountCount === 0),
    disabled: sites.filter((site) => site.status !== 'active'),
  };
  // 按连接筛选时，卡片里只留下符合的连接，没有符合的站点不显示。
  const matches = (account: ManagementAccount) =>
    (kind === null || connectionKind(account) === kind) && (state === null || connectionState(account) === state);
  const byConnection = kind !== null || state !== null;
  const filtered = platform !== null || byConnection || siteId !== null;
  const rows = views[view]
    .filter(
      (site) =>
        (platform === null || site.platform === platform) && (siteId === null || String(site.id) === siteId),
    )
    .map((site) => ({ id: String(site.id), site, accounts: (accountsOf.get(site.id) ?? []).filter(matches) }))
    .filter((row) => !byConnection || row.accounts.length > 0);
  const searchable = useSearchable(sites.length, filtered);
  const clearFilters = () => {
    setView('all');
    setPlatform(null);
    setKind(null);
    setState(null);
    if (siteId !== null) siteEditor.removeParams('siteId');
  };

  /** ids 里既有站点也有单独选的连接，一起提交，没成功的写明是哪一个。 */
  const updateMany = async (
    ids: readonly string[],
    kind: 'enable' | 'disable' | 'delete',
    message: string,
    clear?: () => void,
  ) => {
    const siteIds = editableSites.filter(({ id }) => ids.includes(String(id))).map(({ id }) => id);
    const picked = accounts.filter(({ id }) => ids.includes(connectionKey(id)));
    const result = await action.run(
      async (options) => {
        const siteResult = siteIds.length > 0 ? await api.batchUpdateSites({ ids: siteIds, action: kind }, options, 'ordinary') : {};
        const connectionResult =
          picked.length === 0
            ? {}
            : kind === 'delete'
              ? commandResult(
                  await api.batchUpdateAccounts({ ids: picked.map(({ id }) => id), action: kind }, options),
                )
              : await setConnectionsEnabled(picked, kind === 'enable', options);
        return {
          ...connectionResult,
          success: true,
          failedItems: [
            ...failedItemsOf(siteResult).map((item) => ({
              name: sites.find(({ id }) => id === item.id)?.name,
              message: item.message,
            })),
            ...failedItemsOf(connectionResult).map((item) => ({
              name: picked.find(({ id }) => id === item.id)?.displayName,
              message: item.message,
            })),
          ],
        };
      },
      CONNECTION_DOMAINS,
      message,
    );
    if (result?.failedItems.length === 0) clear?.();
  };

  const setSystemProxy = async (siteIds: number[], enabled: boolean, clear: () => void) => {
    const result = await action.run(
      async (options) => {
        const saved = await api.batchUpdateSites(
          { ids: siteIds, action: enabled ? 'enableSystemProxy' : 'disableSystemProxy' },
          options,
          'ordinary',
        );
        return {
          success: true,
          failedItems: saved.failedItems.map((item) => ({
            name: sites.find(({ id }) => id === item.id)?.name,
            message: item.message,
          })),
        };
      },
      ['sites'],
      enabled ? '站点已改用系统代理' : '站点已关闭系统代理',
    );
    if (result?.failedItems.length === 0) clear();
  };

  const siteMenu = (site: ManagementSite): RowAction[] => {
    const active = site.status === 'active';
    const locked = sharedSiteIds.has(site.id);
    return [
      {
        label: '添加连接',
        icon: <Plus />,
        to: addConnectionPath(site),
      },
      {
        label: '测试模型',
        icon: <Activity />,
        disabled: locked || action.busy || site.accountCount === 0,
        onSelect: () => setTesting(site),
      },
      { label: '打开站点网页', icon: <ExternalLink />, onSelect: () => openPage(site.url) },
      ...(site.externalCheckinUrl
        ? [
            {
              label: '打开签到页',
              icon: <CalendarCheck />,
              onSelect: () => openPage(site.externalCheckinUrl ?? site.url),
            },
          ]
        : []),
      {
        label: site.isPinned ? '取消置顶' : '置顶',
        icon: site.isPinned ? <PinOff /> : <Pin />,
        disabled: locked || action.busy,
        onSelect: () => {
          void action.run(
            (options) => api.updateManagementSite(site.id, { isPinned: !site.isPinned }, options),
            ['sites'],
            site.isPinned ? '已取消置顶' : '已置顶',
          );
        },
      },
      ...(isNarrow
        ? [
            {
              label: active ? '停用' : '启用',
              icon: <Power />,
              disabled: locked || action.busy,
              onSelect: () => {
                void updateMany([String(site.id)], active ? 'disable' : 'enable', active ? '站点已停用' : '站点已启用');
              },
            },
          ]
        : []),
      { label: '编辑站点', icon: <Pencil />, disabled: locked, onSelect: () => siteEditor.open(site) },
      {
        label: '删除站点',
        icon: <Trash2 />,
        disabled: locked || action.busy,
        confirm: {
          title: (
            <>
              删除 <span translate="no">{site.name}</span>？
            </>
          ),
          description: '它的连接和路由通道会一起删除，历史日志保留。',
          confirmLabel: '删除站点',
        },
        onSelect: () => {
          void action.run((options) => api.deleteSite(site.id, options, 'ordinary'), CONNECTION_DOMAINS, '站点已删除');
        },
      },
    ];
  };

  const batch = (ids: string[], clear: () => void) => {
    const siteIds = editableSites.filter(({ id }) => ids.includes(String(id))).map(({ id }) => id);
    const checked = accounts.filter(
      (account) => ids.includes(connectionKey(account.id)) || ids.includes(String(account.siteId)),
    );
    const withBalance = checked.filter((account) => account.capabilities.canRefreshBalance);
    const item = (label: string, onClick: () => void) => (
      <Button size="xs" variant="ghost" disabled={action.busy} onClick={onClick}>
        {label}
      </Button>
    );
    return (
      <>
        {item('启用', () => {
          void updateMany(ids, 'enable', '已启用', clear);
        })}
        {item('停用', () => {
          void updateMany(ids, 'disable', '已停用', clear);
        })}
        {checked.length > 0 &&
          item('检测状态', () => {
            void ops.check(checked);
          })}
        {withBalance.length > 0 &&
          item('刷新余额', () => {
            void ops.refreshBalances(withBalance);
          })}
        <ConfirmButton
          size="xs"
          variant="ghost"
          disabled={action.busy}
          title={`删除所选的 ${ids.length} 项？`}
          description="站点会连同它的连接和路由通道一起删除，历史日志保留。删除后不能恢复。"
          confirmLabel="删除"
          onConfirm={() => {
            void updateMany(ids, 'delete', '已删除', clear);
          }}
        >
          删除
        </ConfirmButton>
        {siteIds.length > 0 && (
          <RowMenu
            name="所选站点"
            items={[
              {
                label: '使用系统代理',
                icon: <Globe />,
                disabled: action.busy,
                onSelect: () => {
                  void setSystemProxy(siteIds, true, clear);
                },
              },
              {
                label: '关闭系统代理',
                icon: <GlobeOff />,
                disabled: action.busy,
                onSelect: () => {
                  void setSystemProxy(siteIds, false, clear);
                },
              },
            ]}
          />
        )}
      </>
    );
  };

  const status = listStatus(resource, connections);
  const visibleAccounts = rows.flatMap((row) => row.accounts);
  const connectTo = connectionEditor.params.get('connect');
  return (
    <div className="space-y-5">
      <PageHeading
        title="站点与连接"
        count={ready ? sites.length : undefined}
        action={
          <>
            {ready && allSites.some((site) => !requiresOAuth(site)) && (
              <Button size="sm" variant="secondary" onClick={() => void navigate(addConnectionPath())}>
                添加连接
              </Button>
            )}
            {sites.length > 0 && (
              <Button
                size="icon-sm"
                variant="ghost"
                title="导出站点"
                aria-label="导出站点"
                onClick={() => exportSites(sites)}
              >
                <Download />
              </Button>
            )}
            {visibleAccounts.length > 0 && (
              <Button
                size="sm"
                variant="secondary"
                disabled={action.busy}
                onClick={() => {
                  void ops.check(visibleAccounts);
                }}
              >
                <Activity />
                {ops.progress || '检测状态'}
              </Button>
            )}
            {(!ready || sites.length > 0) && (
              <CreateButton onClick={() => siteEditor.open(null)}>添加站点</CreateButton>
            )}
          </>
        }
      />
      <ResourceFeedback
        error={resource.error ?? connections.error ?? action.error}
        notice={action.notice}
        retry={() => {
          void resource.reload();
          void connections.reload({ forceRefresh: true });
        }}
      />
      <ConnectionPanel accounts={accounts} onOpen={connectionEditor.open} />
      <TileWall
        label="站点"
        rows={rows}
        initialQuery={siteEditor.params.get('q') ?? ''}
        status={status}
        hasFilters={view !== 'all' || filtered}
        resetKey={[platform, kind, state, siteId, sort].join()}
        onClearFilters={clearFilters}
        filters={
          searchable && (
            <FacetFilter
              groups={[
                {
                  id: 'state',
                  label: '连接状态',
                  value: state,
                  onChange: setState,
                  items: facetsOf(accounts.map(connectionState), String),
                },
                {
                  id: 'kind',
                  label: '连接方式',
                  value: kind,
                  onChange: setKind,
                  items: facetsOf(accounts.map(connectionKind), String),
                },
                {
                  id: 'platform',
                  label: '平台',
                  value: platform,
                  onChange: setPlatform,
                  items: facetsOf(sites.map((site) => site.platform), platformLabel),
                },
                // 从别的页面带着站点过来时才有，平时直接搜索站点名称。
                {
                  id: 'site',
                  label: '站点',
                  value: siteId,
                  onChange: () => siteEditor.removeParams('siteId'),
                  items: sites
                    .filter((site) => String(site.id) === siteId)
                    .map((site) => ({ key: String(site.id), label: site.name, translate: false })),
                },
              ]}
              sort={{ value: sort, onChange: setSort, items: [...SORTS] }}
            />
          )
        }
        // 展开一张卡片时，同一排的其他卡片不跟着拉高。
        className="has-data-expanded:items-start @2xl/wall:grid-cols-2 @5xl/wall:grid-cols-3 @[100rem]/wall:grid-cols-4"
        empty={
          <EmptyMessage
            title="还没有站点"
            action={<Button onClick={() => siteEditor.open(null)}>添加站点</Button>}
          >
            中转站和公益站的地址在这里添加
          </EmptyMessage>
        }
        nameOf={({ site }) => site.name}
        searchText={({ site, accounts: linked }) =>
          `${site.name} ${site.url} ${site.platform} ${platformLabel(site.platform)} ${linked.map(connectionText).join(' ')}`
        }
        views={{
          label: '站点状态',
          value: view,
          onChange: setView,
          items: [
            { id: 'all', label: '全部', count: views.all.length },
            { id: 'attention', label: '需要处理', count: views.attention.length },
            { id: 'unlinked', label: '没有连接', count: views.unlinked.length },
            { id: 'disabled', label: '已停用', count: views.disabled.length },
          ],
        }}
        batch={batch}
        canPickRow={({ site, accounts: linked }) => !sharedSiteIds.has(site.id) && linked.length === site.accountCount}
        itemIds={(row) => row.accounts.map(({ id }) => connectionKey(id))}
        tile={({ site, accounts: linked }, slot) => (
          <SiteCard
            site={site}
            accounts={linked}
            slot={slot}
            onOpen={sharedSiteIds.has(site.id) ? undefined : () => siteEditor.open(site)}
            onOpenConnection={connectionEditor.open}
            menu={siteMenu(site)}
            connection={(account: ManagementAccount) => {
              const label = connectionLabel(account, site.name);
              return {
                models: ops.modelsOf(account),
                repair:
                  ops.repairOf(account) ||
                  (needsCredentialRepair(account) && (
                    <Button size="xs" onClick={() => connectionEditor.open(account)}>
                      更新凭据
                    </Button>
                  )),
                menu: ops.menuOf(account, true).map((item) =>
                  item.label === '删除' && item.confirm
                    ? {
                        ...item,
                        confirm: {
                          ...item.confirm,
                          title: (
                            <>
                              删除{' '}
                              <span translate={label === account.displayName ? 'no' : undefined}>
                                {label}
                              </span>
                              ？
                            </>
                          ),
                        },
                      }
                    : item,
                ),
              };
            }}
            control={
              <Switch
                size="sm"
                className="max-md:hidden"
                aria-label={`启用站点 ${site.name}`}
                checked={site.status === 'active'}
                disabled={action.busy || sharedSiteIds.has(site.id)}
                onCheckedChange={(enabled) => {
                  void updateMany(
                    [String(site.id)],
                    enabled ? 'enable' : 'disable',
                    enabled ? '站点已启用' : '站点已停用',
                  );
                }}
              />
            }
          />
        )}
      />
      {!redirect && siteEditor.target !== undefined &&
        (!siteEditor.target || editableSites.some((site) => site.id === siteEditor.target?.id)) && (
        <Suspense fallback={null}>
          <SiteEditor
            key={siteEditor.target?.id ?? 'create'}
            value={allSites.find((site) => site.id === siteEditor.target?.id)}
            existingSites={allSites}
            onClose={siteEditor.close}
            // 站点加好或已存在时接着填凭据，不用再去找它的卡片。
            onCreated={({ id }) => {
              const created = allSites.find((item) => item.id === id);
              if (created && requiresOAuth(created)) {
                void navigate(addConnectionPath(created));
                return;
              }
              void navigate(`/sites?connect=${id}${fromDashboard ? '&from=dashboard' : ''}`);
            }}
          />
        </Suspense>
      )}
      {!redirect && ready && connectionEditor.target !== undefined &&
        (!connectionEditor.target || accounts.some((account) => account.id === connectionEditor.target?.id)) && (
        <Suspense fallback={null}>
          <ConnectionEditor
            key={connectionEditor.target?.id ?? `create:${connectTo}`}
            value={connectionEditor.target ?? undefined}
            availableSites={allSites}
            siteId={connectTo && connectTo !== 'any' ? connectTo : undefined}
            onClose={connectionEditor.close}
            onSaved={
              fromDashboard && !connectionEditor.target
                ? () => {
                    void navigate('/');
                  }
                : undefined
            }
            onCreateSite={() => {
              if (fromDashboard) {
                connectionEditor.open(undefined);
                void navigate('/sites?create=1&from=dashboard', { replace: true });
                return;
              }
              connectionEditor.close();
              siteEditor.open(null);
            }}
          />
        </Suspense>
      )}
      {ops.drawer}
      {testing && !sharedSiteIds.has(testing.id) && (
        <Suspense fallback={null}>
          <ModelTest site={testing} accounts={accountsOf.get(testing.id) ?? []} onClose={() => setTesting(null)} />
        </Suspense>
      )}
    </div>
  );
}
