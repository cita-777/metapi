import { lazy, Suspense, useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Gauge, Route } from 'lucide-react';
import { api } from '../../../api';
import { resolveProviderLabel } from '../../../domain/enumLabels';
import { disabledOAuthSites, oauthSiteRestoreDescription } from '../../../domain/siteConnection';
import { formatMessage, useI18n } from '@/i18n';
import { useDomainResource } from '@/app/domainResources';
import { useSearchable } from '@/components/shared/useSearchable';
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
import { Button } from '@/components/ui/button';
import { useSidebar } from '@/components/ui/sidebar';
import { connectionProblem } from './management/connectionState';
import { OAuthCard } from './management/OAuthCard';
import { OAuthImport, OAuthRouteUnitEditor, type EditableRouteUnit } from './management/OAuthTools';
import { ResourceFeedback } from './management/ResourceFeedback';
import { editConnectionPath } from './management/siteSetup';
import { commandResult, commandWarnings, useAccounts, useSites, type ManagementAccount } from './management/resourceQueries';
import { CONNECTION_DOMAINS, useConnectionActions } from './management/useConnectionActions';
import { useEditorParams } from './management/useEditorParams';

const ConnectionEditor = lazy(() =>
  import('./management/ConnectionEditor').then((module) => ({ default: module.ConnectionEditor })),
);

/** 服务器每次最多返回这么多条，更多时分批显示。 */
const BATCH = 100;

type View = 'all' | 'attention' | 'disabled';

export default function OAuthPage() {
  const navigate = useNavigate();
  const { t } = useI18n();
  const { isNarrow } = useSidebar();
  const resource = useAccounts();
  const sites = useSites();
  // 尚未创建账号的授权站点也能独立恢复，不依赖当前订阅列表的筛选或分页。
  const disabledSites = disabledOAuthSites(sites.data);
  // 旧链接可以指向未显示的下一批账号，按完整的账号资源定位。
  const subscriptions = resource.data?.accounts.filter((account) => account.oauthProvider);
  const editor = useEditorParams(subscriptions, ['edit', 'focusAccountId'], 'create', ['provider']);
  const editId = editor.params.get('edit') ?? editor.params.get('focusAccountId');
  const ordinary = !editor.params.has('create') && resource.data?.accounts.find(
    (account) => String(account.id) === editId && !account.oauthProvider,
  );
  useEffect(() => {
    if (ordinary) void navigate(editConnectionPath(ordinary.id), { replace: true });
  }, [ordinary, navigate]);
  const ops = useConnectionActions({ quota: true, onEdit: editor.open });
  const { action } = ops;
  const [importing, setImporting] = useState(false);
  const [unitMembers, setUnitMembers] = useState<number[] | null>(null);
  const [routeUnit, setRouteUnit] = useState<EditableRouteUnit | null>(null);
  const [view, setView] = useState<View>('all');
  const [provider, setProvider] = useState<string | null>(null);
  const [selectedSite, setSelectedSite] = useState<string | null>(null);
  const site = editor.params.get('siteId') ?? selectedSite;
  const [page, setPage] = useState({ site, offset: 0 });
  const offset = page.site === site ? page.offset : 0;
  const setOffset = (next: number) => setPage({ site, offset: next });
  const oauth = useDomainResource(
    ['oauth', 'accounts'],
    async (signal) => {
      const result = await api.getManagementOAuthConnections({
        limit: BATCH, offset, ...(site ? { siteId: Number(site) } : {}),
      }, { signal });
      return { ...result, site };
    },
    { resourceKey: JSON.stringify([site, offset]) },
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
  const setSite = (next: string | null) => {
    setPage({ site: next, offset: 0 });
    if (editor.params.has('siteId')) editor.removeParams('siteId');
    setSelectedSite(next);
  };

  const connectionOf = new Map(oauth.data?.items.map((connection) => [connection.accountId, connection]));
  const accounts = (subscriptions ?? [])
    .filter((account) => connectionOf.has(account.id))
    .sort(
      (left, right) =>
        Number(right.isPinned) - Number(left.isPinned) || left.sortOrder - right.sortOrder || left.id - right.id,
    );
  const views: Record<View, ManagementAccount[]> = {
    all: accounts,
    attention: accounts.filter(
      (account) =>
        connectionProblem(account) ||
        (account.status === 'active' && connectionOf.get(account.id)?.lastModelSyncError),
    ),
    disabled: accounts.filter((account) => account.status === 'disabled'),
  };
  const rows = views[view]
    .filter(
      (account) =>
        (provider === null || account.oauthProvider === provider) &&
        (site === null || String(account.siteId) === site),
    )
    .map((account) => ({ id: String(account.id), account }));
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
    const id = unit?.id ?? unit?.routeUnitId;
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

  const batch = (ids: string[], clear: () => void) => {
    const selected = accounts.filter(({ id }) => ids.includes(String(id)));
    const item = (label: string, onClick: () => void) => (
      <Button size="xs" variant="ghost" disabled={action.busy} onClick={onClick}>
        {label}
      </Button>
    );
    // 有没成功的就保留选择，处理后可以直接再试。
    const setEnabled = async (enabled: boolean) => {
      const result = await ops.setEnabled(selected, enabled);
      if (result?.failedItems.length === 0) clear();
    };
    return (
      <>
        {item('启用', () => {
          void setEnabled(true);
        })}
        {item('停用', () => {
          void setEnabled(false);
        })}
        {item('刷新额度', () => {
          void ops.check(selected);
        })}
        {selected.length > 1 && item('合并为路由单元', () => setUnitMembers(selected.map(({ id }) => id)))}
        <ConfirmButton
          size="xs"
          variant="ghost"
          disabled={action.busy}
          title={`删除所选的 ${ids.length} 个订阅账号？`}
          description="它们的路由通道会一起移除，历史日志保留。删除后不能恢复。"
          confirmLabel="删除"
          onConfirm={() => {
            void action
              .run(
                (options) =>
                  api.batchUpdateAccounts({ ids: selected.map(({ id }) => id), action: 'delete' }, options),
                CONNECTION_DOMAINS,
                '订阅账号已删除',
              )
              .then((result) => {
                if (result && commandWarnings(commandResult(result)).length === 0) clear();
              });
          }}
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
            <Button variant="secondary" size="sm" onClick={() => setImporting(true)}>
              导入凭据
            </Button>
            {rows.length > 0 && (
              <Button
                variant="secondary"
                size="sm"
                disabled={action.busy}
                onClick={() => {
                  void ops.check(rows.map(({ account }) => account));
                }}
              >
                <Gauge />
                刷新额度
              </Button>
            )}
            {!empty && <CreateButton onClick={() => editor.open(null)}>添加订阅账号</CreateButton>}
          </>
        }
      />
      <ResourceFeedback
        error={resource.error ?? oauth.error ?? sites.error ?? action.error}
        notice={action.notice}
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
                    (options) => api.updateManagementSite(host.id, { status: 'active' }, options, 'oauth'),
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
        initialQuery={editor.params.get('q') ?? ''}
        status={status}
        hasFilters={view !== 'all' || filtered}
        resetKey={[provider, site].join()}
        onClearFilters={() => {
          setView('all');
          setProvider(null);
          setSite(null);
        }}
        filters={
          searchable && (
            <FacetFilter
              groups={[
                {
                  id: 'provider',
                  label: '提供商',
                  value: provider,
                  onChange: setProvider,
                  items: facet(
                    (account) => account.oauthProvider ?? '',
                    (account) => resolveProviderLabel(account.oauthProvider ?? '').label,
                  ),
                },
                {
                  id: 'site',
                  label: '站点',
                  value: site,
                  onChange: setSite,
                  items: facet((account) => String(account.siteId), (account) => account.site.name, subscriptions ?? []),
                },
              ]}
            />
          )
        }
        empty={
          <EmptyMessage
            title="还没有订阅账号"
            action={<Button onClick={() => editor.open(null)}>添加订阅账号</Button>}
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
          onChange: setView,
          items: [
            { id: 'all', label: '全部', count: views.all.length },
            { id: 'attention', label: '需要处理', count: views.attention.length },
            { id: 'disabled', label: '已停用', count: views.disabled.length },
          ],
        }}
        batch={batch}
        tile={({ account }, slot) => (
          <OAuthCard
            account={account}
            connection={connectionOf.get(account.id)}
            slot={slot}
            control={ops.switchOf(account)}
            action={ops.repairOf(account)}
            menu={menuOf(account)}
            onOpen={() => editor.open(account)}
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
      {!ordinary && editor.target !== undefined && (
        <Suspense fallback={null}>
          <ConnectionEditor
            oauth
            key={editor.target?.id ?? `create:${editor.params.get('provider')}`}
            provider={editor.params.get('provider') ?? undefined}
            value={editor.target ?? undefined}
            onClose={editor.close}
          />
        </Suspense>
      )}
      {ops.drawer}
      {importing && <OAuthImport onClose={() => setImporting(false)} />}
      {unitMembers && <OAuthRouteUnitEditor accountIds={unitMembers} onClose={() => setUnitMembers(null)} />}
      {routeUnit && <OAuthRouteUnitEditor unit={routeUnit} onClose={() => setRouteUnit(null)} />}
    </div>
  );
}
