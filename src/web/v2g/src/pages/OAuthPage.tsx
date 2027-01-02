import { lazy, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Gauge, Route } from 'lucide-react';
import { api } from '../../../api';
import { resolveProviderLabel } from '../../../domain/enumLabels';
import { disabledOAuthSites, oauthSiteRestoreDescription } from '../../../domain/siteConnection';
import { formatMessage, useI18n } from '@/i18n';
import { useDomainResource } from '@/app/domainResources';
import { useSearchable } from '@/components/shared/useSearchable';
import { useFilters } from '@/components/shared/address';
import { Drawers } from '@/components/shared/Drawers';
import { RefreshInterval } from '@/components/shared/RefreshInterval';
import { FacetFilter } from '@/components/shared/FacetFilter';
import { TileWall } from '@/components/shared/Ledger';
import {
  ConfirmButton,
  CreateButton,
  EmptyMessage,
  listStatus,
  PageHeading,
} from '@/components/shared/ManagementUi';
import type { RowAction } from '@/components/shared/RowMenu';
import { flipPicked } from '@/components/shared/useSwitches';
import { Button } from '@/components/ui/button';
import { Popover, PopoverContent, PopoverTitle, PopoverTrigger } from '@/components/ui/overlays';
import { Switch } from '@/components/ui/switch';
import { useSidebar } from '@/components/ui/sidebar';
import { connectionProblem } from './management/connectionState';
import { OAuthCard } from './management/OAuthCard';
import { OAuthImport, OAuthRouteUnitEditor, type EditableRouteUnit } from './management/OAuthTools';
import { ResourceFeedback } from './management/ResourceFeedback';
import { editConnectionPath } from './management/siteSetup';
import { useAccounts, useSites, type ManagementAccount } from './management/resourceQueries';
import { useConnectionActions } from './management/useConnectionActions';
import { CONNECTION_DOMAINS, useConnectionSwitches } from './management/useConnectionSwitches';
import { useEditorParams } from './management/useEditorParams';

const ConnectionEditor = lazy(() =>
  import('./management/ConnectionEditor').then((module) => ({ default: module.ConnectionEditor })),
);

/** 服务器每次最多返回这么多条，更多时分批显示。 */
const BATCH = 100;

/** provider 已经用来指定新建哪一家的账号，按提供商筛选用 type。 */
const FILTERS = { view: ['all', 'attention', 'disabled'], type: null, siteId: null } as const;
type View = (typeof FILTERS.view)[number];

/** 还没读到数据时用同一个空数组，开关按它换没换来判断有没有读到新的。 */
const NO_ACCOUNTS: ManagementAccount[] = [];

export default function OAuthPage() {
  const [refreshSeconds, setRefreshSeconds] = useState(0);
  const navigate = useNavigate();
  const { t } = useI18n();
  const { isNarrow } = useSidebar();
  const resource = useAccounts(refreshSeconds * 1000);
  const sites = useSites();
  // 尚未创建账号的授权站点也能独立恢复，不依赖当前订阅列表的筛选或分页。
  const disabledSites = disabledOAuthSites(sites.data);
  const forwardingSites = sites.data?.filter(({ oauthProvider }) =>
    oauthProvider === 'codex' || oauthProvider === 'antigravity') ?? [];
  const filters = useFilters(FILTERS);
  const { view, type: provider, siteId: site } = filters.values;
  const [page, setPage] = useState({ site, offset: 0 });
  // 站点筛选和浏览器前进、后退都以地址为准，切走时丢掉旧站点的批次。
  const setOffset = (next: number) => setPage({ site, offset: next });
  if (page.site !== site) setOffset(0);
  const offset = page.offset;
  const power = useConnectionSwitches(resource.data?.accounts ?? NO_ACCOUNTS, { view: `${filters.place} ${offset}` });
  // 旧链接可以指向未显示的下一批账号，按完整的账号资源定位。
  const subscriptions = resource.data ? power.rows.filter((account) => account.oauthProvider) : undefined;
  const editor = useEditorParams(subscriptions, ['edit', 'focusAccountId', 'models'], 'create', ['provider']);
  const seeingModels = editor.params.has('models');
  const seeModels = (account: ManagementAccount) => editor.open(account, 'models');
  const editId = editor.params.get('edit') ?? editor.params.get('focusAccountId');
  const ordinary = !editor.params.has('create') && resource.data?.accounts.find(
    (account) => String(account.id) === editId && !account.oauthProvider,
  );
  useEffect(() => {
    if (ordinary) void navigate(editConnectionPath(ordinary.id), { replace: true });
  }, [ordinary, navigate]);
  const ops = useConnectionActions({ power, quota: true, onEdit: editor.open, onModels: seeModels });
  const { action } = ops;
  const [importing, setImporting] = useState(false);
  const [unitMembers, setUnitMembers] = useState<number[] | null>(null);
  const [routeUnit, setRouteUnit] = useState<EditableRouteUnit | null>(null);
  const oauth = useDomainResource(
    ['oauth', 'accounts'],
    async (signal) => {
      const result = await api.listOAuthConnections({
        limit: BATCH, offset, ...(site ? { siteId: Number(site) } : {}),
      }, { signal });
      return { ...result, site };
    },
    { resourceKey: JSON.stringify([site, offset]), pollIntervalMs: refreshSeconds * 1000 },
  );
  useEffect(() => {
    // 删除后末批可能已不存在。只回退当前站点、当前批次，避免覆盖新的筛选或翻页操作。
    const result = oauth.data;
    if (!result || !offset || result.site !== site || result.offset !== offset) return;
    if (result.items.length || result.total > offset) return;
    const lastOffset = Math.max(0, Math.ceil(result.total / BATCH) - 1) * BATCH;
    setPage((current) => current.site === site && current.offset === offset
      ? { site, offset: lastOffset }
      : current);
  }, [oauth.data, offset, site]);

  const connectionOf = new Map(oauth.data?.items.map((connection) => [connection.accountId, connection]));
  const accounts = (subscriptions ?? [])
    .filter((account) => connectionOf.get(account.id)?.identityRevision === account.identityRevision)
    .sort(
      (left, right) =>
        Number(right.isPinned) - Number(left.isPinned) || left.sortOrder - right.sortOrder || left.id - right.id,
    );
  const inView: Record<View, (account: ManagementAccount) => boolean> = {
    all: () => true,
    attention: (account) =>
      Boolean(
        connectionProblem(account) ||
          (account.status === 'active' && connectionOf.get(account.id)?.modelSyncFailed),
      ),
    disabled: (account) => account.status === 'disabled',
  };
  const countOf = (id: View) => accounts.filter(inView[id]).length;
  // 刚拨过的账号按拨动之前的样子归类，换筛选以后才重新归位。
  const rows = accounts
    .filter(
      (account) =>
        inView[view](power.placed(account)) &&
        (provider === null || account.oauthProvider === provider) &&
        (site === null || String(account.siteId) === site),
    )
    // 回读时同一个 ID 可能已换绑。旧选择只属于当时勾选的身份。
    .map((account) => ({ id: `${account.id}:${account.identityRevision}`, account }));
  const filtered = provider !== null || site !== null;
  const searchable = useSearchable(accounts.length, filtered);
  const facet = (
    keyOf: (account: ManagementAccount) => string,
    labelOf: (account: ManagementAccount) => string,
    source = accounts,
  ) => {
    const groups = new Map<string, { key: string; label: string; count: number; translate: false }>();
    for (const account of source) {
      const key = keyOf(account);
      const group = groups.get(key);
      if (group) group.count++;
      else groups.set(key, { key, label: labelOf(account), count: 1, translate: false });
    }
    return [...groups.values()];
  };
  const status = listStatus(resource, oauth);
  const total = oauth.data?.total ?? 0;
  // 空列表自己带添加按钮，标题旁不重复。
  const empty = status === 'ready' && accounts.length === 0;

  const unitOf = (account: ManagementAccount): EditableRouteUnit | null => {
    const unit = connectionOf.get(account.id)?.routeUnit;
    const id = unit?.id;
    return unit && id !== undefined ? { id, name: unit.name, strategy: unit.strategy } : null;
  };
  const menuOf = (account: ManagementAccount): RowAction[] => {
    const unit = unitOf(account);
    const actions = ops.menuOf(account, isNarrow);
    if (!unit) return actions;
    return [
      ...actions,
      {
        label: '编辑路由单元',
        icon: <Route />,
        onSelect: () => setRouteUnit(unit),
      },
    ];
  };

  const batch = (ids: string[], dropRows: (ids: readonly string[]) => void) => {
    const picked = rows.filter(({ id }) => ids.includes(id));
    const selected = picked.map(({ account }) => account);
    const drop = (done: readonly string[]) =>
      dropRows(picked.filter(({ account }) => done.includes(String(account.id))).map(({ id }) => id));
    const item = (label: string, onClick: () => void, disabled = false) => (
      <Button size="xs" variant="ghost" disabled={disabled} onClick={onClick}>
        {label}
      </Button>
    );
    const setEnabled = (enabled: boolean) => flipPicked(power, selected, enabled, (count) => `${count} 个订阅账号`, drop);
    return (
      <>
        {item('启用', () => void setEnabled(true))}
        {item('停用', () => void setEnabled(false))}
        {item('刷新额度', () => void ops.check(selected), ops.checking)}
        {selected.length > 1 && item('合并为路由单元', () => setUnitMembers(selected.map(({ id }) => id)))}
        <ConfirmButton
          size="xs"
          variant="ghost"
          disabled={action.busy}
          title={`删除所选的 ${ids.length} 个订阅账号？`}
          description="它们的路由通道会一起移除，历史日志保留。删除后不能恢复。"
          confirmLabel="删除"
          onConfirm={() => void ops.removeSubscriptions(selected, drop)}
        >
          删除
        </ConfirmButton>
      </>
    );
  };

  return (
    <div className="space-y-5">
      <PageHeading
        title="OAuth 管理"
        count={oauth.data?.total}
        action={
          <>
            <RefreshInterval seconds={refreshSeconds} onChange={setRefreshSeconds} options={[5, 10, 15, 30]} />
            {forwardingSites.length > 0 && (
              <Popover>
                <PopoverTrigger>
                  <Button variant="secondary" size="sm">原文转发</Button>
                </PopoverTrigger>
                <PopoverContent align="end" className="w-80 max-w-[calc(100vw-2rem)] space-y-3">
                  <PopoverTitle>同协议时保留原始内容</PopoverTitle>
                  <p className="cb-muted text-xs leading-relaxed">
                    按站点生效。Codex 需匹配账号，Antigravity 需匹配项目。仍使用站点凭据。
                  </p>
                  {forwardingSites.map((host) => (
                    <label key={host.id} className="flex items-center justify-between gap-3 text-sm">
                      <span translate="no" className="min-w-0 wrap-anywhere">{host.name}</span>
                      <Switch
                        checked={host.preserveOriginalContent}
                        disabled={action.busy || sites.refreshing || !!sites.error}
                        onCheckedChange={(preserveOriginalContent) => {
                          void action.run(
                            (options) => api.patchSite(host.id, { scope: 'oauth', preserveOriginalContent }, options),
                            ['sites'],
                            '原文转发设置已保存',
                          );
                        }}
                      />
                    </label>
                  ))}
                </PopoverContent>
              </Popover>
            )}
            <Button variant="secondary" size="sm" onClick={() => setImporting(true)}>
              导入凭据
            </Button>
            {rows.length > 0 && (
              <Button
                variant="secondary"
                size="sm"
                disabled={ops.checking}
                onClick={() => {
                  void ops.check(rows.map(({ account }) => account));
                }}
              >
                <Gauge />
                刷新额度
              </Button>
            )}
            {!empty && <CreateButton onClick={() => editor.create()}>添加订阅账号</CreateButton>}
          </>
        }
      />
      <ResourceFeedback
        error={resource.error ?? oauth.error ?? sites.error}
        retry={() => {
          void resource.reload({ forceRefresh: true });
          void oauth.reload();
          void sites.reload();
        }}
      />
      {disabledSites.length > 0 && (
        <section className="cb-pane space-y-3 px-5 py-4 max-sm:px-4">
          <h2 className="text-sm font-semibold">已停用的授权站点</h2>
          {disabledSites.map((host) => (
            <div key={host.id} className="flex flex-wrap items-center justify-between gap-2 text-sm">
              <span translate="no" className="min-w-0 flex-1 wrap-anywhere">{host.name}</span>
              <ConfirmButton
                size="sm"
                variant="secondary"
                aria-label={formatMessage('启用站点 {0}', { 0: host.name }, t)}
                disabled={action.busy || sites.refreshing || !!sites.error}
                title={<span translate="no" className="wrap-anywhere">{formatMessage('启用站点“{0}”？', { 0: host.name }, t)}</span>}
                description={oauthSiteRestoreDescription(host)}
                confirmLabel="确认启用"
                onConfirm={() => {
                  void action.run(
                    (options) => api.patchSite(host.id, { scope: 'oauth', status: 'active' }, options),
                    CONNECTION_DOMAINS,
                    '站点已启用',
                  );
                }}
              >
                启用站点
              </ConfirmButton>
            </div>
          ))}
        </section>
      )}
      <TileWall
        label="订阅账号"
        rows={rows}
        status={status}
        hasFilters={filters.narrowed}
        onClearFilters={() => {
          setOffset(0);
          filters.clear();
        }}
        filters={
          searchable && (
            <FacetFilter
              groups={[
                {
                  id: 'provider',
                  label: '提供商',
                  value: provider,
                  onChange: filters.setter('type'),
                  items: facet(
                    (account) => account.oauthProvider ?? '',
                    (account) => resolveProviderLabel(account.oauthProvider ?? '').label,
                  ),
                },
                {
                  id: 'site',
                  label: '站点',
                  value: site,
                  onChange: filters.setter('siteId'),
                  items: facet((account) => String(account.siteId), (account) => account.site.name, subscriptions ?? []),
                },
              ]}
            />
          )
        }
        empty={
          <EmptyMessage
            title="还没有订阅账号"
            action={<Button onClick={() => editor.create()}>添加订阅账号</Button>}
          >
            可以授权 Codex、Claude、Antigravity 订阅账号
          </EmptyMessage>
        }
        nameOf={({ account }) => account.displayName}
        searchText={({ account }) => {
          const connection = connectionOf.get(account.id);
          return [
            account.displayName,
            account.username,
            account.oauthProvider,
            account.note,
            account.site.name,
            connection?.email,
            connection?.projectId,
            connection?.accountKey,
            connection?.routeUnit?.name,
          ].join(' ');
        }}
        views={{
          label: '订阅账号状态',
          value: view,
          onChange: filters.setter('view'),
          items: [
            { id: 'all', label: '全部', count: countOf('all') },
            { id: 'attention', label: '需要处理', count: countOf('attention') },
            { id: 'disabled', label: '已停用', count: countOf('disabled') },
          ],
        }}
        batch={batch}
        openId={rows.find(({ account }) => account.id === editor.target?.id)?.id}
        tile={({ account }, slot) => (
          <OAuthCard
            account={account}
            connection={connectionOf.get(account.id)}
            slot={slot}
            failure={power.failure(account)}
            control={ops.switchOf(account)}
            action={ops.repairOf(account)}
            menu={menuOf(account)}
            // 正在看模型时换到另一个账号，接着看它的模型。
            onOpen={() =>
              seeingModels && account.id !== editor.target?.id ? seeModels(account) : editor.open(account)
            }
            onOpenUnit={() => setRouteUnit(unitOf(account))}
            footer={ops.modelsOf(account)}
          />
        )}
      />
      {total > BATCH && (
        <div className="flex items-center justify-end gap-3 text-xs">
          <Button
            size="sm"
            variant="secondary"
            disabled={offset === 0}
            onClick={() => setOffset(Math.max(0, offset - BATCH))}
          >
            上一批
          </Button>
          <span className="cb-muted tabular-nums">
            {offset + 1}–{offset + (oauth.data?.items.length ?? 0)} / {total}
          </span>
          <Button
            size="sm"
            variant="secondary"
            disabled={offset + BATCH >= total}
            onClick={() => setOffset(offset + BATCH)}
          >
            下一批
          </Button>
        </div>
      )}
      <Drawers>
        {!ordinary && editor.target !== undefined && (
          <ConnectionEditor
            oauth
            key={editor.target?.id ?? `create:${editor.params.get('provider')}`}
            provider={editor.params.get('provider') ?? undefined}
            value={editor.target ?? undefined}
            live={subscriptions?.find((account) => account.id === editor.target?.id)}
            models={{
              open: seeingModels,
              onOpen: (open) => {
                if (editor.target) editor.open(editor.target, open ? 'models' : undefined);
              },
            }}
            onClose={editor.close}
          />
        )}
        {importing && <OAuthImport onClose={() => setImporting(false)} />}
        {unitMembers && <OAuthRouteUnitEditor accountIds={unitMembers} onClose={() => setUnitMembers(null)} />}
        {routeUnit && <OAuthRouteUnitEditor unit={routeUnit} onClose={() => setRouteUnit(null)} />}
      </Drawers>
    </div>
  );
}
