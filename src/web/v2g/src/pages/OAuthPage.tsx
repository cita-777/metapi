import { lazy, Suspense, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Gauge, Route } from 'lucide-react';
import { api } from '../../../api';
import { resolveProviderLabel } from '../../../domain/enumLabels';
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
import { commandResult, commandWarnings, useAccounts, type ManagementAccount } from './management/resourceQueries';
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
  const { isNarrow } = useSidebar();
  const [offset, setOffset] = useState(0);
  const resource = useAccounts();
  const oauth = useDomainResource(
    ['oauth', 'accounts'],
    (signal) => api.getManagementOAuthConnections({ limit: BATCH, offset }, { signal }),
    { resourceKey: offset },
  );
  const editor = useEditorParams(resource.data?.accounts, ['edit', 'focusAccountId'], 'create', ['provider']);
  const ops = useConnectionActions({ quota: true, onEdit: editor.open });
  const { action } = ops;
  const [importing, setImporting] = useState(false);
  const [unitMembers, setUnitMembers] = useState<number[] | null>(null);
  const [routeUnit, setRouteUnit] = useState<EditableRouteUnit | null>(null);
  const [view, setView] = useState<View>('all');
  const [provider, setProvider] = useState<string | null>(null);
  const [site, setSite] = useState<string | null>(null);

  const connectionOf = new Map(oauth.data?.items.map((connection) => [connection.accountId, connection]));
  const accounts = (resource.data?.accounts ?? [])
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
  const facet = (keyOf: (account: ManagementAccount) => string, labelOf: (account: ManagementAccount) => string) =>
    [...new Map(accounts.map((account) => [keyOf(account), account])).values()].map((account) => ({
      key: keyOf(account),
      label: labelOf(account),
      count: accounts.filter((other) => keyOf(other) === keyOf(account)).length,
      translate: false,
    }));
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
          title={<>删除所选的 {ids.length} 个订阅账号？</>}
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
        error={resource.error ?? oauth.error ?? action.error}
        notice={action.notice}
        retry={() => {
          void resource.reload({ forceRefresh: true });
          void oauth.reload();
        }}
      />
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
                  items: facet((account) => String(account.siteId), (account) => account.site.name),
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
            可以授权 Codex、Claude、Gemini 等订阅账号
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
      {editor.target !== undefined && (
        <Suspense fallback={null}>
          <ConnectionEditor
            oauth
            key={editor.target?.id ?? 'create'}
            provider={editor.params.get('provider') ?? undefined}
            value={editor.target ?? undefined}
            onClose={editor.close}
            onCreateSite={() => {
              void navigate('/sites?create=1');
            }}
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
