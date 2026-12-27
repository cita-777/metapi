import { OpenRouterKeys, useOpenRouterKeySync, type KeyActionProps } from "../../../components/OpenRouterKeys";
import { usesManagementKey } from "../../../domain/modelKey";
import { formatMessage, useI18n } from '../../../i18n';
import { lazy, Suspense, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { Check, Copy, Layers, Pencil, Power, RefreshCw, Trash2, Users } from "lucide-react";
import { Badge } from "@/components/ui/primitives";
import { Button } from "@/components/ui/button";
import { Input, Switch } from "@/components/ui/controls";
import { useSidebar } from "@/components/ui/sidebar";
import { FacetFilter } from "@/components/shared/FacetFilter";
import { useSearchable } from "@/components/shared/useSearchable";
import { Ledger } from "@/components/shared/Ledger";
import { Monogram } from "@/components/shared/Monogram";
import type { RowAction } from "@/components/shared/RowMenu";
import {
  Choice,
  Editor,
  ConfirmButton,
  PageHeading,
  CreateButton,
  EmptyMessage,
  listStatus,
} from "@/components/shared/ManagementUi";
import { invalidateDomains, type DomainId } from "@/app/domainResources";
import { copyToClipboard } from "../../../browser";
import { isRecord } from "../../../valueHelpers";
import { resolveConnectionLabel } from "../../../domain/connectionLabel";
import {
  api,
  commandResult,
  hasSiteTokens,
  useAccounts,
  useTokens,
  useResourceAction,
  type ManagementToken,
} from "./management/resourceQueries";
import { ResourceFeedback } from "./management/ResourceFeedback";
import { useEditorParams } from "./management/useEditorParams";
import { addConnectionPath, editConnectionPath } from './management/siteSetup';
const TokenEditor = lazy(() =>
  import("./management/TokenEditor").then((module) => ({
    default: module.TokenEditor,
  })),
);

const TOKEN_DOMAINS: DomainId[] = ["tokens", "accounts", "models", "routes"];

/** 令牌现在不能用的原因；能用或手动停用时为空。 */
function tokenProblem(token: ManagementToken): string {
  if (token.identityStatus === "quarantined") return "所属连接换过账号，需要重新同步";
  return token.valueStatus === "ready" ? "" : "站点只返回了带星号的令牌";
}

/** 同步完成后的提示：新增和更新了几个，有没有跳过的连接。 */
function syncMessage(result: Record<string, unknown>): string {
  if (result.reason === "metadata_only") return "OpenRouter 不返回已有 Key 的完整内容，已跳过同步，保留本地令牌";
  const summary = isRecord(result.summary) ? result.summary : {};
  const parts = [
    { count: result.created, text: (count: number) => `新增 ${count} 个` },
    { count: result.updated, text: (count: number) => `更新 ${count} 个` },
    { count: summary.skipped, text: (count: number) => `跳过 ${count} 个连接` },
  ].flatMap(({ count, text }) => (typeof count === "number" && count > 0 ? [text(count)] : []));
  return ["令牌同步已完成", ...parts].join("，");
}

type View = "all" | "attention" | "disabled";

function KeyAction({ active, danger, ...props }: KeyActionProps) {
  return <Button size="xs" variant={active ? (danger ? 'destructive' : 'default') : 'secondary'}
    className={danger && !active ? 'text-destructive' : undefined} {...props} />;
}

export default function TokensPage() {
  const { t } = useI18n();
  const { isNarrow } = useSidebar();
  const navigate = useNavigate();
  const [search, setSearch] = useSearchParams();
  const accountId = Number(search.get("accountId")) || undefined;
  const resource = useTokens(accountId);
  const accounts = useAccounts();
  const action = useResourceAction();
  const [showKeys, setShowKeys] = useState(false);
  const keySync = useOpenRouterKeySync(() => invalidateDomains(TOKEN_DOMAINS));
  const keyConnections = (accounts.data?.accounts ?? [])
    .filter((account) => (!accountId || account.id === accountId) && usesManagementKey(account.site.platform)
      && hasSiteTokens(account) && account.status === 'active' && account.site.status === 'active')
    .map((account) => ({
      accountId: account.id, siteId: account.siteId, expectedIdentityRevision: account.identityRevision,
      label: `${resolveConnectionLabel(account).label} @ ${account.site.name}`,
    }));
  const manageKeys = keyConnections.length > 0 && (
    <Button variant="secondary" size="sm" onClick={() => setShowKeys(true)}>管理上游 Key</Button>
  );
  const { params, removeParams, target, open, close } = useEditorParams(
    resource.data ?? undefined,
    ["edit", "focusTokenId"],
  );
  const [view, setView] = useState<View>("all");
  const [site, setSite] = useState<string | null>(null);
  const [group, setGroup] = useState<string | null>(null);
  const all = resource.data ?? [];
  const groupOf = (token: ManagementToken) => token.tokenGroup || "default";
  const tokens = all.filter(
    (token) =>
      (site === null || String(token.site.id) === site) &&
      (group === null || groupOf(token) === group),
  );
  const narrowed = accountId !== undefined || site !== null || group !== null;
  const searchable = useSearchable(resource.data?.length, narrowed);
  const chooseAccount = (id: string | null) =>
    setSearch(
      (previous) => {
        const next = new URLSearchParams(previous);
        if (id) next.set("accountId", id);
        else next.delete("accountId");
        return next;
      },
      { replace: true },
    );
  const views: Record<View, ManagementToken[]> = {
    all: tokens,
    attention: tokens.filter((token) => tokenProblem(token)),
    disabled: tokens.filter((token) => token.enabled !== true && !tokenProblem(token)),
  };
  const rows = views[view].map((token) => ({ id: String(token.id), token }));
  const status = listStatus(resource);
  // 空列表自己带这些按钮，标题旁不重复。
  const empty = status === "ready" && all.length === 0;
  // 令牌属于登录类连接。一个都没有时，先引导去添加连接。
  const needsConnection =
    all.length === 0 &&
    accounts.data !== null &&
    !accounts.data.accounts.some(hasSiteTokens);
  // 只有一个令牌的连接，默认令牌必然是它，不用标出来。
  const tokensPerAccount = new Map<number, number>();
  for (const token of all)
    tokensPerAccount.set(token.accountId, (tokensPerAccount.get(token.accountId) ?? 0) + 1);
  const sync = () => {
    void action.run(
      (options) =>
        accountId
          ? api.syncAccountTokens(accountId, options)
          : api.syncAllAccountTokens(false, options),
      TOKEN_DOMAINS,
      syncMessage,
    );
  };
  const toggle = (token: ManagementToken, enabled: boolean) => {
    void action.run(
      (options) =>
        api.updateManagementAccountToken(
          token.id,
          { enabled, expectedRevision: token.revision },
          options,
        ),
      TOKEN_DOMAINS,
      enabled ? "令牌已启用" : "令牌已停用",
    );
  };
  const makeDefault = (token: ManagementToken) => {
    void action.run(
      (options) =>
        api.updateManagementAccountToken(
          token.id,
          { isDefault: true, expectedRevision: token.revision },
          options,
        ),
      TOKEN_DOMAINS,
      "默认令牌已更换",
    );
  };
  const copy = (token: ManagementToken) => {
    void action.run(
      async (options) => {
        const result = commandResult(
          await api.getAccountTokenValue(token.id, options),
        );
        if (typeof result.token !== "string")
          throw new Error("服务器未返回完整令牌");
        await copyToClipboard(result.token);
        return { success: true };
      },
      [],
      "令牌已复制",
    );
  };
  const menuOf = (token: ManagementToken): RowAction[] => [
    ...(usesManagementKey(token.site.platform) ? [] : [{
      label: "复制令牌",
      icon: <Copy />,
      disabled: action.busy || token.valueStatus !== "ready",
      onSelect: () => copy(token),
    }]),
    ...(!token.isDefault && token.enabled && !tokenProblem(token) &&
    (tokensPerAccount.get(token.accountId) ?? 0) > 1
      ? [
          {
            label: "设为默认",
            icon: <Check />,
            disabled: action.busy,
            onSelect: () => makeDefault(token),
          },
        ]
      : []),
    {
      label: "查看连接",
      icon: <Users />,
      to: editConnectionPath(token.account.id),
    },
    ...(isNarrow && !tokenProblem(token)
      ? [
          {
            label: token.enabled ? "停用" : "启用",
            icon: <Power />,
            disabled: action.busy,
            onSelect: () => toggle(token, !token.enabled),
          },
        ]
      : []),
    { label: "编辑", icon: <Pencil />, onSelect: () => open(token) },
    {
      label: "删除",
      icon: <Trash2 />,
      disabled: action.busy,
      confirm: {
        title: (
          <>
            删除 <span translate="no">{token.name}</span>？
          </>
        ),
        description: usesManagementKey(token.site.platform) ? "仅移除本地记录，OpenRouter 上的 Key 仍然存在" : "站点上的令牌也会一起删除。站点删除失败时，这里的记录会保留。",
        confirmLabel: "删除令牌",
      },
      onSelect: () => {
        void action.run(
          (options) => api.deleteAccountToken(token.id, options),
          TOKEN_DOMAINS,
          "令牌已删除",
        );
      },
    },
  ];
  return (
    <div className="space-y-5">
      <PageHeading
        title="账号令牌"
        count={resource.data?.length}
        action={
          !empty && (
            <>
              <Button
                variant="secondary"
                size="sm"
                disabled={action.busy}
                onClick={sync}
              >
                <RefreshCw />
                同步上游令牌
              </Button>
              {manageKeys}
              <CreateButton onClick={() => open(null)}>创建令牌</CreateButton>
            </>
          )
        }
      />
      <ResourceFeedback
        error={resource.error ?? action.error}
        notice={action.notice}
        retry={() => {
          void resource.reload();
        }}
      />
      <Ledger
        label="令牌"
        rows={rows}
        twoColumns
        initialQuery={params.get("q") ?? ""}
        status={status}
        hasFilters={view !== "all" || (narrowed && all.length > 0)}
        resetKey={[accountId, site, group].join()}
        onClearFilters={() => {
          setView("all");
          setSite(null);
          setGroup(null);
          if (accountId !== undefined) chooseAccount(null);
        }}
        empty={
          <EmptyMessage
            title={accountId ? "这个连接还没有令牌" : "还没有账号令牌"}
            action={
              <>
                {needsConnection ? (
                  <Button asChild>
                    <Link to={addConnectionPath()}>添加连接</Link>
                  </Button>
                ) : (
                  <>
                    <Button onClick={() => open(null)}>创建令牌</Button>
                    {manageKeys}
                    <Button
                      variant="secondary"
                      disabled={action.busy}
                      onClick={sync}
                    >
                      同步上游令牌
                    </Button>
                  </>
                )}
                {accountId !== undefined && (
                  <Button
                    variant="ghost"
                    onClick={() => removeParams("accountId")}
                  >
                    查看全部令牌
                  </Button>
                )}
              </>
            }
          >
            API Key 和 OAuth 连接不需要令牌，添加后就能用
          </EmptyMessage>
        }
        filters={
          searchable && (
            <FacetFilter
              groups={[
                {
                  id: "account",
                  label: "连接",
                  value: accountId ? String(accountId) : null,
                  onChange: chooseAccount,
                  items: (accounts.data?.accounts ?? [])
                    .filter((account) => hasSiteTokens(account) || account.id === accountId)
                    .map((account) => ({ key: String(account.id), ...resolveConnectionLabel(account) })),
                },
                {
                  id: "site",
                  label: "站点",
                  value: site,
                  onChange: setSite,
                  items: [...new Map(all.map((token) => [token.site.id, token.site.name]))].map(
                    ([id, label]) => ({ key: String(id), label, translate: false }),
                  ),
                },
                {
                  id: "group",
                  label: "分组",
                  value: group,
                  onChange: setGroup,
                  items: [...new Set(all.map(groupOf))].sort().map((name) =>
                    name === "default"
                      ? { key: name, label: "默认" }
                      : { key: name, label: name, translate: false },
                  ),
                },
              ]}
            />
          )
        }
        views={{
          label: "令牌状态",
          value: view,
          onChange: setView,
          items: [
            { id: "all", label: "全部", count: views.all.length },
            { id: "attention", label: "需要处理", count: views.attention.length },
            { id: "disabled", label: "已停用", count: views.disabled.length },
          ],
        }}
        searchText={({ token }) =>
          `${token.name} ${token.tokenMasked} ${token.tokenGroup ?? ""} ${token.account.username ?? ""} ${token.site.name}`
        }
        batch={(ids) => {
          const update = (
            kind: "enable" | "disable" | "delete",
            message: string,
          ) => {
            void action.run(
              (options) =>
                api.batchUpdateAccountTokens(
                  { ids: ids.map(Number), action: kind },
                  options,
                ),
              TOKEN_DOMAINS,
              message,
            );
          };
          return (
            <>
              <Button
                size="xs"
                variant="ghost"
                disabled={action.busy}
                onClick={() => update("enable", "令牌已启用")}
              >
                启用
              </Button>
              <Button
                size="xs"
                variant="ghost"
                disabled={action.busy}
                onClick={() => update("disable", "令牌已停用")}
              >
                停用
              </Button>
              <ConfirmButton
                size="xs"
                variant="ghost"
                disabled={action.busy}
                title={`删除所选的 ${ids.length} 个令牌？`}
                description={all.some((token) => ids.includes(String(token.id)) && usesManagementKey(token.site.platform))
                  ? "OpenRouter 令牌仅从本地移除，其他站点的令牌会同时从上游删除"
                  : "站点上的令牌也会一起删除，使用它们的其他程序会无法调用。删除后不能恢复。"}
                confirmLabel="删除令牌"
                onConfirm={() => update("delete", "令牌已删除")}
              >
                删除
              </ConfirmButton>
            </>
          );
        }}
        line={({ token }) => {
          const problem = tokenProblem(token);
          const group = token.tokenGroup && token.tokenGroup !== "default" ? token.tokenGroup : "";
          return {
            name: token.name,
            avatar: <Monogram name={token.site.name} state={problem ? "warn" : "on"} />,
            title: (
              <>
                <span translate="no" title={`${token.name} ${token.tokenMasked}`} className="truncate">
                  {token.name}
                </span>
                {token.isDefault && (tokensPerAccount.get(token.accountId) ?? 0) > 1 && (
                  <Badge variant="secondary" className="shrink-0">默认</Badge>
                )}
              </>
            ),
            subtitle: problem ? (
              <span className="font-medium text-[var(--cb-warn)]">{problem}</span>
            ) : (
              <span translate="no" title={`${token.account.username ?? ""} ${token.site.name}`.trim()}>
                <span className="cb-muted">{token.site.name}</span>
                <span className="ml-2">
                  {token.account.username || `${t("连接")} #${token.accountId}`}
                </span>
                {group && <span title={formatMessage('分组 {0}', { 0: group }, t)} className="ml-2">{group}</span>}
              </span>
            ),
            cells: [
              token.modelAllowlist !== null && {
                id: "models",
                className: "max-sm:hidden",
                content: (
                  <span
                    title={`只能使用 ${token.modelAllowlist.length} 个模型`}
                    className="cb-faint inline-flex items-center gap-1.5 tabular-nums"
                  >
                    <Layers className="size-3.5" aria-hidden="true" />
                    {token.modelAllowlist.length}
                  </span>
                ),
              },
            ],
            control: (
              <span className="flex justify-end md:w-18">
                {token.valueStatus !== "ready" ? (
                  <Button size="xs" onClick={() => open(token)}>
                    补全令牌
                  </Button>
                ) : (
                  <Switch
                    size="sm"
                    className="max-md:hidden"
                    aria-label={`启用令牌 ${token.name}`}
                    checked={token.enabled === true}
                    disabled={action.busy || token.identityStatus === "quarantined"}
                    onCheckedChange={(enabled) => toggle(token, enabled)}
                  />
                )}
              </span>
            ),
            menu: menuOf(token),
            dim: token.enabled !== true && !problem,
            onOpen: () => open(token),
          };
        }}
      />
      {showKeys && (
        <Editor title="管理上游 Key" onClose={() => setShowKeys(false)}>
          <OpenRouterKeys connections={keyConnections} preferred={accountId} Action={KeyAction} Input={Input}
            renderChoice={(props) => <Choice {...props} searchable label="所属连接" />}
            localSync={keySync} />
        </Editor>
      )}
      {target !== undefined && (
        <Suspense fallback={null}>
          <TokenEditor
            key={target?.id ?? "create"}
            value={target ?? undefined}
            connId={accountId ? String(accountId) : undefined}
            onClose={close}
            onCreateConnection={() => navigate(addConnectionPath())}
          />
        </Suspense>
      )}
    </div>
  );
}
