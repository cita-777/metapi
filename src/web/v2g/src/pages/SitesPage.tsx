import { lazy, useCallback, useEffect, useMemo } from 'react';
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
import type { ApiRequestOptions } from '../../../api';
import { ordinarySiteName } from '../../../domain/siteConnection';
import { useDrawerAddress, useFilters } from '@/components/shared/address';
import { Drawers } from '@/components/shared/Drawers';
import { FacetFilter } from '@/components/shared/FacetFilter';
import { useSearchable } from '@/components/shared/useSearchable';
import { inTurn } from '@/components/shared/inTurn';
import { TileWall } from '@/components/shared/Ledger';
import {
  ConfirmButton,
  CreateButton,
  EmptyMessage,
  listStatus,
  PageHeading,
} from '@/components/shared/ManagementUi';
import { RowMenu, type RowAction } from '@/components/shared/RowMenu';
import { useSwitches } from '@/components/shared/useSwitches';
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
  runPicked,
  useSiteAccounts,
  useSites,
  type ManagementAccount,
  type ManagementSite,
} from './management/resourceQueries';
import { connectionKey, connectionText, SiteCard } from './management/SiteCard';
import { addConnectionPath, ordinarySites, platformLabel, requiresOAuth, subscriptionTarget } from './management/siteSetup';
import { useConnectionActions } from './management/useConnectionActions';
import {
  catchUpRoutes,
  CONNECTION_DOMAINS,
  connectionSwitch,
  useConnectionSwitches,
} from './management/useConnectionSwitches';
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

const FILTERS = {
  view: ['all', 'attention', 'unlinked', 'disabled'],
  state: null,
  kind: null,
  platform: null,
  // 从别的页面带着站点过来时才有，平时直接搜索站点名称。
  siteId: null,
} as const;
type View = (typeof FILTERS.view)[number];

const SORTS = [
  { value: 'custom', label: '默认顺序' },
  { value: 'balance-desc', label: '余额最多' },
  { value: 'balance-asc', label: '余额最少' },
] as const;

/** 数出每个选项有多少条，没有的选项不列出来。 */
function facetsOf(values: readonly string[], label: (value: string) => string, translate = true) {
  const counts = new Map<string, number>();
  for (const value of values) counts.set(value, (counts.get(value) ?? 0) + 1);
  return [...counts]
    .sort((left, right) => right[1] - left[1])
    .map(([key, count]) => ({ key, label: label(key), count, translate }));
}

/** 还没读到数据时用同一个空数组，开关按它换没换来判断有没有读到新的。 */
const NO_SITES: ManagementSite[] = [];
const NO_ACCOUNTS: ManagementAccount[] = [];

function siteFailures(items: Awaited<ReturnType<typeof api.sites.batch>>) {
  return items.flatMap(item => item.write === 'failed' ? [{ id: item.id, message: item.reason }] : []);
}

const siteSwitch = {
  isOn: ({ status }: ManagementSite) => status === 'active',
  turn: (site: ManagementSite, on: boolean): ManagementSite => ({ ...site, status: on ? 'active' : 'disabled' }),
  nameOf: ordinarySiteName,
  save: async (sites: readonly ManagementSite[], on: boolean, options: ApiRequestOptions) => {
    const ids = sites.map(({ id }) => id);
    const failed = siteFailures(await api.sites.batch(ids, on ? 'enable' : 'disable', options));
    if (on && failed.length < sites.length) catchUpRoutes();
    return failed;
  },
  domains: CONNECTION_DOMAINS,
};

/** 站点启用或停用时，服务器会把它的连接一起改掉。读到新数据之前先照着显示。 */
function followSite(account: ManagementAccount, site?: ManagementSite): ManagementAccount {
  if (!site || site.status === account.site.status) return account;
  const { status } = site;
  const followed = site.oauthProvider ? account.status : status !== 'active' ? 'disabled' : account.status === 'disabled' ? 'active' : account.status;
  return { ...account, status: followed, site: { ...account.site, status } };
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
  const connections = useSiteAccounts();
  const allSites = resource.data ?? NO_SITES;
  const allAccounts = connections.data?.accounts ?? NO_ACCOUNTS;
  const ready = Boolean(resource.data && connections.data);
  const filters = useFilters(FILTERS);
  const { view, state, kind, platform, siteId } = filters.values;
  const siteSwitches = useSwitches<ManagementSite>({
    ...siteSwitch,
    rows: allSites,
    // 站点启停会带动它的连接，这些连接也留在原处。
    onFlip: (flipped) => power.hold(flipped.flatMap(linkedOf)),
    onSaved: (saved, on) => power.confirm(saved.filter(site => !site.oauthProvider).flatMap(linkedOf), on),
    shouldRefresh: () => !power.saving(),
    view: filters.place,
  });
  const siteOf = useMemo(
    () => new Map(siteSwitches.rows.map(site => [site.id, site])),
    [siteSwitches.rows],
  );
  const implied = useCallback(
    (account: ManagementAccount) => followSite(account, siteOf.get(account.siteId)),
    [siteOf],
  );
  const power = useConnectionSwitches(allAccounts, { view: filters.place, implied });
  const { sites, accounts, accountsOf, sharedSiteIds } = ordinarySites(
    ready ? siteSwitches.rows : NO_SITES,
    [...power.rows].sort(byOrder),
  );
  const linkedOf = ({ id }: ManagementSite) => accountsOf.get(id) ?? NO_ACCOUNTS;
  const editableSites = sites.filter((site) => !sharedSiteIds.has(site.id));
  // 两个编辑器同时只开一个，打开其中一个就换掉另一个。
  const siteEditor = useEditorParams(editableSites, ['edit', 'focusSiteId'], 'create', ['connection', 'models', 'connect', 'from']);
  const connectionEditor = useEditorParams(accounts, ['connection', 'models'], 'connect', ['edit', 'focusSiteId', 'create', 'from']);
  const seeingModels = connectionEditor.params.has('models');
  const seeModels = (account: ManagementAccount) => connectionEditor.open(account, 'models');
  const redirect = ready ? subscriptionTarget(siteEditor.params, allSites, allAccounts) : null;
  useEffect(() => {
    if (redirect) void navigate(redirect, { replace: true });
  }, [redirect, navigate]);
  const ops = useConnectionActions({ power, onEdit: connectionEditor.open, onModels: seeModels });
  const { action } = ops;
  const fromDashboard = siteEditor.params.get('from') === 'dashboard';
  const order = useFilters({ sort: SORTS.map((item) => item.value) });
  const { sort } = order.values;
  const test = useDrawerAddress(['test']);
  const testing = test.isOpen ? editableSites.find((site) => String(site.id) === test.params.get('test')) : undefined;

  // 没有普通连接的站点排在后面。
  sites.sort(
    (left, right) =>
      Number(right.isPinned) - Number(left.isPinned) ||
      Number(left.accountCount === 0) - Number(right.accountCount === 0) ||
      (sort === 'custom' ? 0 : ((left.totalBalanceUsd ?? 0) - (right.totalBalanceUsd ?? 0)) * (sort === 'balance-asc' ? 1 : -1)) ||
      byOrder(left, right),
  );
  const inView: Record<View, (site: ManagementSite, linked: readonly ManagementAccount[]) => boolean> = {
    all: () => true,
    attention: (site, linked) => site.status === 'active' && linked.some((account) => connectionProblem(account)),
    unlinked: (_site, linked) => linked.length === 0,
    disabled: (site) => site.status !== 'active',
  };
  const countOf = (id: View) => sites.filter((site) => inView[id](site, linkedOf(site))).length;
  // 按连接筛选时，卡片里只留下符合的连接，没有符合的站点不显示。
  const matches = (account: ManagementAccount) =>
    (kind === null || connectionKind(account) === kind) && (state === null || connectionState(account) === state);
  const byConnection = kind !== null || state !== null;
  // 刚拨过的站点和连接按拨动之前的样子归类，换筛选以后才重新归位。
  const rows = sites
    .filter(
      (site) =>
        (platform === null || site.platform === platform) &&
        (siteId === null || String(site.id) === siteId) &&
        inView[view](siteSwitches.placed(site), linkedOf(site).map((account) => power.placed(account))),
    )
    .map((site) => ({
      id: String(site.id),
      site,
      accounts: linkedOf(site).filter((account) => matches(power.placed(account))),
    }))
    .filter((row) => !byConnection || row.accounts.length > 0);
  const searchable = useSearchable(sites.length, filters.narrowed);
  /** 打开新建连接的表单。只能授权的站点去授权页。 */
  const connect = (site: ManagementSite) => {
    if (requiresOAuth(site)) void navigate(addConnectionPath(site));
    else connectionEditor.create({ connect: site.id });
  };

  /** ids 里既有站点也有单独选的连接。 */
  const pickedOf = (ids: readonly string[]) => ({
    pickedSites: editableSites.filter(({ id }) => ids.includes(String(id))),
    pickedAccounts: accounts.filter(({ id }) => ids.includes(connectionKey(id))),
  });

  /** 所选的站点和连接一起启停，没成功的继续选着。 */
  const setMany = async (ids: readonly string[], on: boolean, drop: (ids: readonly string[]) => void) => {
    const tellFlipped = siteSwitches.beginBatchNotice(on);
    const { pickedSites, pickedAccounts } = pickedOf(ids);
    const { isOn, blocked } = connectionSwitch;
    // 普通站点已处于目标状态时，仍对所选连接应用批量操作。授权宿主保留单独的连接开关。
    const rest = pickedSites
      .filter((site) => !site.oauthProvider && !siteSwitches.saving(site) && siteSwitch.isOn(site) === on)
      .flatMap(linkedOf)
      .filter((account) => (isOn(account) !== on || power.saving(account)) && !blocked(account, on) && !pickedAccounts.includes(account));
    const [siteResult, accountResult] = await Promise.all([
      siteSwitches.setAll(pickedSites, on),
      power.setAll([...pickedAccounts, ...rest], on),
    ]);
    if (siteResult.aborted || accountResult.aborted) return;
    const flippedSites = siteSwitches.currentResult(siteResult);
    const flippedAccounts = power.currentResult(accountResult);
    const thing = (sites: number, connections: number) => {
      if (connections === 0) return `${sites} 个站点`;
      return sites === 0 ? `${connections} 个连接` : `${sites} 个站点和 ${connections} 个连接`;
    };
    const failed = [...flippedSites.failed, ...flippedAccounts.failed];
    const count = flippedSites.done.length + flippedAccounts.done.length;
    // 做完之前又拨了回去，以后一次的结果为准。
    if (count + failed.length === 0) return;
    const savedAccounts = new Set(flippedAccounts.done.map(({ id }) => id));
    const incompleteSites = new Set(rest.filter(({ id }) => !savedAccounts.has(id)).map(({ siteId }) => siteId));
    drop([
      ...flippedSites.done.filter(({ id }) => !incompleteSites.has(id)).map(({ id }) => String(id)),
      ...flippedAccounts.done.map(({ id }) => connectionKey(id)),
    ]);
    tellFlipped({
      done: count > 0 && thing(flippedSites.done.length, flippedAccounts.done.length),
      left: thing(flippedSites.failed.length, flippedAccounts.failed.length),
      failed,
    });
  };

  /** 没删掉的继续选着，写明是哪一个。 */
  const deleteMany = async (ids: readonly string[], drop: (ids: readonly string[]) => void) => {
    const { pickedSites, pickedAccounts } = pickedOf(ids);
    const result = await action.run(
      (options) =>
        inTurn(async () => {
          const deleted = pickedSites.length === 0 ? [] : await api.sites.batch(pickedSites.map(({ id }) => id), 'delete', options);
          const kept = siteFailures(deleted);
          const accountsResult = await api.batchUpdateAccounts({ ids: pickedAccounts.map(({ id }) => id), action: 'delete' }, options);
          const keptAccounts = accountsResult.failedItems;
          return {
            success: true,
            kept: [...kept.map(({ id }) => String(id)), ...keptAccounts.map(({ id }) => connectionKey(Number(id)))],
            failedItems: [
              ...accountsResult.syncFailures.map(({ id, message }) => ({ name: accounts.find(account => account.id === id)?.displayName, message })),
              ...deleted.flatMap(item => item.sync === 'failed'
                ? [{ name: sites.find(site => site.id === item.id)?.name, message: item.syncReason }] : []),
              ...kept.map(({ id, message }) => ({ name: sites.find((site) => site.id === id)?.name, message })),
              ...keptAccounts.map(({ id, message }) => ({
                name: accounts.find((account) => account.id === id)?.displayName,
                message,
              })),
            ],
          };
        }),
      CONNECTION_DOMAINS,
      '已删除',
    );
    if (result) drop(ids.filter((id) => !result.kept.includes(id)));
  };

  const setSystemProxy = (picked: readonly ManagementSite[], enabled: boolean, drop: (ids: readonly string[]) => void) => {
    void runPicked(action, picked, {
      nameOf: ordinarySiteName,
      request: async (ids, options) => {
        const items = await api.sites.batch(ids, enabled ? 'enableSystemProxy' : 'disableSystemProxy', options);
        return { successIds: items.filter(item => item.write !== 'failed').map(item => item.id), failedItems: siteFailures(items) };
      },
      domains: ['sites'],
      message: enabled ? '站点已改用系统代理' : '站点已关闭系统代理',
      drop,
    });
  };

  const siteMenu = (site: ManagementSite): RowAction[] => {
    const active = site.status === 'active';
    const locked = sharedSiteIds.has(site.id);
    return [
      {
        label: '添加连接',
        icon: <Plus />,
        onSelect: () => connect(site),
      },
      {
        label: '测试模型',
        icon: <Activity />,
        disabled: locked || action.busy || site.accountCount === 0,
        onSelect: () => test.open({ test: site.id }),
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
            (options) => api.patchSite(site.id, { scope: 'ordinary', isPinned: !site.isPinned }, options),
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
              disabled: locked,
              onSelect: () => {
                void siteSwitches.set(site, !active);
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
          void action.run(
            (options) => inTurn(() => api.sites.remove(site.id, options)),
            CONNECTION_DOMAINS,
            '站点已删除',
          );
        },
      },
    ];
  };

  const batch = (ids: string[], drop: (ids: readonly string[]) => void) => {
    const { pickedSites } = pickedOf(ids);
    const checked = accounts.filter(
      (account) => ids.includes(connectionKey(account.id)) || ids.includes(String(account.siteId)),
    );
    const withBalance = checked.filter((account) => account.capabilities.canRefreshBalance);
    const item = (label: string, onClick: () => void, disabled = false) => (
      <Button size="xs" variant="ghost" disabled={disabled} onClick={onClick}>
        {label}
      </Button>
    );
    return (
      <>
        {item('启用', () => void setMany(ids, true, drop))}
        {item('停用', () => void setMany(ids, false, drop))}
        {checked.length > 0 && item('检测状态', () => void ops.check(checked), ops.checking)}
        {withBalance.length > 0 && item('刷新余额', () => void ops.refreshBalances(withBalance), ops.checking)}
        <ConfirmButton
          size="xs"
          variant="ghost"
          disabled={action.busy}
          title={`删除所选的 ${ids.length} 项？`}
          description="站点会连同它的连接和路由通道一起删除，历史日志保留。删除后不能恢复。"
          confirmLabel="删除"
          onConfirm={() => {
            void deleteMany(ids, drop);
          }}
        >
          删除
        </ConfirmButton>
        {pickedSites.length > 0 && (
          <RowMenu
            name="所选站点"
            items={[
              {
                label: '使用系统代理',
                icon: <Globe />,
                disabled: action.busy,
                onSelect: () => setSystemProxy(pickedSites, true, drop),
              },
              {
                label: '关闭系统代理',
                icon: <GlobeOff />,
                disabled: action.busy,
                onSelect: () => setSystemProxy(pickedSites, false, drop),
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
              <Button size="sm" variant="secondary" onClick={() => connectionEditor.create({ connect: 'any' })}>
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
                disabled={ops.checking}
                onClick={() => {
                  void ops.check(visibleAccounts);
                }}
              >
                <Activity />
                检测状态
              </Button>
            )}
            {(!ready || sites.length > 0) && (
              <CreateButton onClick={() => siteEditor.create()}>添加站点</CreateButton>
            )}
          </>
        }
      />
      <ResourceFeedback
        error={resource.error ?? connections.error}
        retry={() => {
          void resource.reload();
          void connections.reload({ forceRefresh: true });
        }}
      />
      <ConnectionPanel accounts={accounts} onOpen={connectionEditor.open} />
      <TileWall
        label="站点"
        rows={rows}
        status={status}
        hasFilters={filters.narrowed}
        onClearFilters={filters.clear}
        filters={
          searchable && (
            <FacetFilter
              groups={[
                {
                  id: 'state',
                  label: '连接状态',
                  value: state,
                  onChange: filters.setter('state'),
                  items: facetsOf(accounts.map(connectionState), String),
                },
                {
                  id: 'kind',
                  label: '连接方式',
                  value: kind,
                  onChange: filters.setter('kind'),
                  items: facetsOf(accounts.map(connectionKind), String),
                },
                {
                  id: 'platform',
                  label: '平台',
                  value: platform,
                  onChange: filters.setter('platform'),
                  items: facetsOf(sites.map((site) => site.platform), platformLabel),
                },
                {
                  id: 'site',
                  label: '站点',
                  value: siteId,
                  onChange: filters.setter('siteId'),
                  items: sites
                    .filter((site) => String(site.id) === siteId)
                    .map((site) => ({ key: String(site.id), label: site.name, translate: false })),
                },
              ]}
              sort={{ value: sort, onChange: order.setter('sort'), items: [...SORTS] }}
            />
          )
        }
        // 展开一张卡片时，同一排的其他卡片不跟着拉高。
        className="has-data-expanded:items-start @2xl/wall:grid-cols-2 @5xl/wall:grid-cols-3 @[100rem]/wall:grid-cols-4"
        empty={
          <EmptyMessage
            title="还没有站点"
            action={<Button onClick={() => siteEditor.create()}>添加站点</Button>}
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
          onChange: filters.setter('view'),
          items: [
            { id: 'all', label: '全部', count: countOf('all') },
            { id: 'attention', label: '需要处理', count: countOf('attention') },
            { id: 'unlinked', label: '没有连接', count: countOf('unlinked') },
            { id: 'disabled', label: '已停用', count: countOf('disabled') },
          ],
        }}
        batch={batch}
        canPickRow={({ site, accounts: linked }) => !sharedSiteIds.has(site.id) && linked.length === site.accountCount}
        itemIds={(row) => row.accounts.map(({ id }) => connectionKey(id))}
        openId={siteEditor.target?.id}
        tile={({ site, accounts: linked }, slot) => (
          <SiteCard
            site={site}
            accounts={linked}
            placed={power.placed}
            slot={slot}
            onOpen={sharedSiteIds.has(site.id) ? undefined : () => siteEditor.open(site)}
            // 正在看模型时换到另一个连接，接着看它的模型。
            onOpenConnection={(account) =>
              seeingModels && account.id !== connectionEditor.target?.id
                ? seeModels(account)
                : connectionEditor.open(account)
            }
            openConnection={connectionEditor.target?.id}
            onConnect={() => connect(site)}
            menu={siteMenu(site)}
            failure={siteSwitches.failure(site)}
            connection={(account: ManagementAccount) => {
              const label = connectionLabel(account, site.name);
              return {
                failure: power.failure(account),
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
                disabled={sharedSiteIds.has(site.id)}
                {...siteSwitches.propsOf(site)}
              />
            }
          />
        )}
      />
      <Drawers>
        {!redirect && siteEditor.target !== undefined &&
          (!siteEditor.target || editableSites.some((site) => site.id === siteEditor.target?.id)) && (
          <SiteEditor
            key={siteEditor.target?.id ?? 'create'}
            value={allSites.find((site) => site.id === siteEditor.target?.id)}
            existingSites={allSites}
            onClose={siteEditor.close}
            // 站点加好或已存在时接着填凭据，不用再去找它的卡片。
            onCreated={({ id }) => {
              const created = allSites.find((item) => item.id === id);
              if (created && requiresOAuth(created)) void navigate(addConnectionPath(created));
              else connectionEditor.create({ connect: id, from: fromDashboard ? 'dashboard' : null });
            }}
          />
        )}
        {!redirect && ready && connectionEditor.target !== undefined &&
          (!connectionEditor.target || accounts.some((account) => account.id === connectionEditor.target?.id)) && (
          <ConnectionEditor
            key={connectionEditor.target?.id ?? `create:${connectTo}`}
            value={connectionEditor.target ?? undefined}
            live={accounts.find((account) => account.id === connectionEditor.target?.id)}
            onCheck={() => {
              const account = accounts.find(({ id }) => id === connectionEditor.target?.id);
              if (account) void ops.check([account]);
            }}
            checking={ops.checking}
            models={{
              open: seeingModels,
              onOpen: (open) => {
                if (connectionEditor.target) connectionEditor.open(connectionEditor.target, open ? 'models' : undefined);
              },
              sharedSite: connectionEditor.target ? sharedSiteIds.has(connectionEditor.target.siteId) : false,
            }}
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
            onCreateSite={() => siteEditor.create({ from: fromDashboard ? 'dashboard' : null })}
          />
        )}
        {testing && (
          <ModelTest key={testing.id} site={testing} accounts={accountsOf.get(testing.id) ?? []} onClose={test.close} />
        )}
      </Drawers>
    </div>
  );
}
