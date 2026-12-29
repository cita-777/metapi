import { tokenTarget } from "../../../api";
import { keyFailures, singleKey, withBatchStop } from "./management/keyActions";
import { OpenRouterKeys, useOpenRouterKeySync, type KeyActionProps } from "../../../components/OpenRouterKeys";
import { usesManagementKey } from "../../../domain/modelKey";
import { formatMessage, useI18n } from '../../../i18n';
import { lazy } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Check, Copy, Pencil, Power, RefreshCw, Trash2, Users } from "lucide-react";
import { Badge } from "@/components/ui/primitives";
import { Button } from "@/components/ui/button";
import { Input, Switch } from "@/components/ui/controls";
import { useSidebar } from "@/components/ui/sidebar";
import { useDrawerAddress, useFilters } from "@/components/shared/address";
import { BrandAvatar } from "@/components/shared/BrandAvatar";
import { Drawers } from "@/components/shared/Drawers";
import { FacetFilter } from "@/components/shared/FacetFilter";
import { useSearchable } from "@/components/shared/useSearchable";
import { copyText } from "@/components/shared/CopyButton";
import { inTurn } from "@/components/shared/inTurn";
import { Ledger } from "@/components/shared/Ledger";
import { Monogram } from "@/components/shared/Monogram";
import type { RowAction } from "@/components/shared/RowMenu";
import { flipPicked, useSwitches } from "@/components/shared/useSwitches";
import {
  Choice,
  Editor,
  ConfirmButton,
  PageHeading,
  CreateButton,
  EmptyMessage,
  listStatus,
} from "@/components/shared/ManagementUi";
import { toast } from "@/components/ui/toast";
import { invalidateDomains, type DomainId } from "@/app/domainResources";
import type { ApiRequestOptions } from "../../../api";
import { resolveConnectionLabel } from "../../../domain/connectionLabel";
import { connectionNamer } from "./management/connectionNames";
import {
  api,
  BATCH_LIMIT,
  hasSiteTokens,
  runPicked,
  useAccounts,
  useTokens,
  useResourceAction,
  type ManagementToken,
} from "./management/resourceQueries";
import { ResourceFeedback } from "./management/ResourceFeedback";
import { useEditorParams } from "./management/useEditorParams";
import { addConnectionPath, editConnectionPath } from './management/siteSetup';
import { syncTokens } from "./operations/syncTokens";
const TokenEditor = lazy(() =>
  import("./management/TokenEditor").then((module) => ({
    default: module.TokenEditor,
  })),
);

const TOKEN_DOMAINS: DomainId[] = ["tokens", "accounts", "models", "routes"];

const pendingCreation = (token: ManagementToken) => token.source === "creation_pending" && token.valueStatus !== "ready";

/** 令牌现在不能用的原因；能用或手动停用时为空。 */
function tokenProblem(token: ManagementToken): string {
  if (token.identityStatus === "quarantined") return "所属连接换过账号，需要重新同步";
  if (pendingCreation(token)) return "请到站点核对并补全令牌，补全后仍停用";
  return token.valueStatus === "ready" ? "" : "站点只返回了带星号的令牌";
}

/** 还没读到数据时用同一个空数组，开关按它换没换来判断有没有读到新的。 */
const NO_TOKENS: ManagementToken[] = [];

const nameOf = ({ name }: ManagementToken) => name;

const tokenSwitch = {
  isOn: ({ enabled }: ManagementToken) => enabled === true,
  turn: (token: ManagementToken, enabled: boolean): ManagementToken => ({ ...token, enabled }),
  nameOf,
  blocked: (token: ManagementToken, on: boolean) => (on ? tokenProblem(token) || undefined : undefined),
  save: async (tokens: readonly ManagementToken[], on: boolean, options: ApiRequestOptions) => {
    const result = await api.accountTokens.batch({ targets: tokens.map(tokenTarget), action: on ? "enable" : "disable" }, options);
    return keyFailures(result);
  },
  atOnce: BATCH_LIMIT,
  keepSelectedVersion: true,
  stopOnError: true,
  domains: TOKEN_DOMAINS,
};

const readToken = (token: ManagementToken) => api.accountTokens.readSecret(tokenTarget(token));

const FILTERS = {
  view: ["all", "attention", "disabled"],
  accountId: null,
  site: null,
  group: null,
} as const;
type View = (typeof FILTERS.view)[number];

const inView: Record<View, (token: ManagementToken) => boolean> = {
  all: () => true,
  attention: (token) => tokenProblem(token) !== "",
  disabled: (token) => token.enabled !== true && !tokenProblem(token),
};

/** 令牌能做什么：哪个分组、能用哪些模型。最后是令牌的头尾几位，和站点上的对得上号。 */
function TokenScope({ token, group }: { token: ManagementToken; group: string }) {
  const { t } = useI18n();
  const [first, ...others] = token.modelAllowlist ?? [];
  return (
    <span className="cb-faint flex h-10 items-center gap-5 text-xs">
      <span translate="no" title={group && formatMessage("分组 {0}", { 0: group }, t)} className="cb-muted w-[22%] shrink-0 truncate">
        {group}
      </span>
      {first === undefined ? (
        <span className="min-w-0 flex-1 truncate">{token.modelAllowlist ? "没有可用的模型" : "全部模型"}</span>
      ) : (
        <span title={token.modelAllowlist?.join("\n")} className="cb-muted flex min-w-0 flex-1 items-center gap-2">
          <BrandAvatar model={first} size={16} />
          <span translate="no" className="truncate">{first}</span>
          {others.length > 0 && <span className="shrink-0 tabular-nums">{`另有 ${others.length} 个`}</span>}
        </span>
      )}
      <span translate="no" className="shrink-0 font-mono max-lg:hidden">{token.tokenMasked}</span>
    </span>
  );
}

function KeyAction({ active, danger, ...props }: KeyActionProps) {
  return <Button size="xs" variant={active ? (danger ? 'destructive' : 'default') : 'secondary'}
    className={danger && !active ? 'text-destructive' : undefined} {...props} />;
}

export default function TokensPage() {
  const { t } = useI18n();
  const { isNarrow } = useSidebar();
  const navigate = useNavigate();
  const filters = useFilters(FILTERS);
  const { view, site, group } = filters.values;
  const accountId = Number(filters.values.accountId) || undefined;
  const resource = useTokens(accountId);
  const accounts = useAccounts();
  const action = useResourceAction({ floating: true });
  // 同步要等站点逐个回应，不挡住删除、换默认这些操作。
  const slow = useResourceAction({ floating: true });
  const power = useSwitches<ManagementToken>({
    ...tokenSwitch,
    rows: resource.data ?? NO_TOKENS,
    view: filters.place,
  });
  const all = power.rows;
  const keysDrawer = useDrawerAddress(["upstreamKeys", "edit", "focusTokenId", "create"]);
  const showKeys = keysDrawer.isOpen && keysDrawer.params.has("upstreamKeys");
  const keySync = useOpenRouterKeySync(() => invalidateDomains(TOKEN_DOMAINS));
  const keyConnections = (accounts.data?.accounts ?? [])
    .filter((account) => (!accountId || account.id === accountId) && usesManagementKey(account.site.platform)
      && hasSiteTokens(account) && account.status === 'active' && account.site.status === 'active')
    .map((account) => ({
      accountId: account.id, siteId: account.siteId, expectedIdentityRevision: account.identityRevision,
      label: `${resolveConnectionLabel(account).label} @ ${account.site.name}`,
    }));
  const manageKeys = keyConnections.length > 0 && (
    <Button variant="secondary" size="sm" onClick={() => keysDrawer.open({ upstreamKeys: 1 })}>管理上游 Key</Button>
  );
  const { target, open, create, close } = useEditorParams(
    resource.data ? all : undefined,
    ["edit", "focusTokenId"],
    "create",
    ["upstreamKeys"],
  );
  const groupOf = (token: ManagementToken) => token.tokenGroup || "default";
  const tokens = all.filter(
    (token) =>
      (site === null || String(token.site.id) === site) &&
      (group === null || groupOf(token) === group),
  );
  const searchable = useSearchable(resource.data?.length, filters.narrowed);
  const countOf = (id: View) => tokens.filter((token) => inView[id](token)).length;
  // 刚拨过的留在原处，换筛选以后才归到别处。
  const rows = tokens
    .filter((token) => inView[view](power.placed(token)))
    .map((token) => ({ id: String(token.id), token }));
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
    const connections = connectionNamer(accounts.data?.accounts ?? [], t);
    void slow.run((options, say, wait) => syncTokens(accountId, accounts.data?.accounts.find(row => row.id === accountId)?.identityRevision, connections, options, say, wait), TOKEN_DOMAINS);
  };
  const menuOf = (token: ManagementToken): RowAction[] => [
    ...(usesManagementKey(token.site.platform) ? [] : [{
      label: "复制令牌",
      icon: <Copy />,
      disabled: token.valueStatus !== "ready",
      onSelect: () => {
        void copyText(readToken(token)).then((done) => done && toast.success("令牌已复制"));
      },
    }]),
    ...(!token.isDefault && token.enabled && !tokenProblem(token) &&
    (tokensPerAccount.get(token.accountId) ?? 0) > 1
      ? [
          {
            label: "设为默认",
            icon: <Check />,
            disabled: action.busy || power.awaitingRead(token),
            onSelect: () => {
              void action.run(
                (options) => inTurn(() => api.accountTokens.setDefault(tokenTarget(token), options)),
                TOKEN_DOMAINS,
                "默认令牌已更换",
              );
            },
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
            disabled: power.awaitingRead(token),
            onSelect: () => void power.set(token, !token.enabled),
          },
        ]
      : []),
    { label: "编辑", icon: <Pencil />, onSelect: () => open(token) },
    {
      label: "删除",
      icon: <Trash2 />,
      disabled: action.busy || power.awaitingRead(token),
      confirm: {
        title: (
          <>
            删除 <span translate="no">{token.name}</span>？
          </>
        ),
        description: pendingCreation(token) ? "仅删除本地待补全记录和限制。站点上的令牌仍然存在，下次同步可能自动启用。"
          : usesManagementKey(token.site.platform) ? "仅移除本地记录，OpenRouter 上的 Key 仍然存在" : "站点上的令牌也会一起删除。站点删除失败时，这里的记录会保留。",
        confirmLabel: "删除令牌",
      },
      onSelect: () => {
        void action.run(
          (options) => inTurn(() => singleKey(api.accountTokens.batch({ targets: [tokenTarget(token)], action: "delete" }, options))),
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
                disabled={slow.busy}
                onClick={sync}
              >
                <RefreshCw />
                同步上游令牌
              </Button>
              {manageKeys}
              <CreateButton onClick={() => create()}>创建令牌</CreateButton>
            </>
          )
        }
      />
      <ResourceFeedback
        error={resource.error}
        retry={() => {
          void resource.reload();
        }}
      />
      <Ledger
        label="令牌"
        rows={rows}
        openId={target?.id}
        status={status}
        // 选中的连接一个令牌都没有时，显示它自己的说明，不算筛选无结果。
        hasFilters={filters.narrowed && all.length > 0}
        onClearFilters={filters.clear}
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
                    <Button onClick={() => create()}>创建令牌</Button>
                    {manageKeys}
                    <Button
                      variant="secondary"
                      disabled={slow.busy}
                      onClick={sync}
                    >
                      同步上游令牌
                    </Button>
                  </>
                )}
                {accountId !== undefined && (
                  <Button
                    variant="ghost"
                    onClick={filters.clear}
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
                  onChange: filters.setter("accountId"),
                  items: (accounts.data?.accounts ?? [])
                    .filter((account) => hasSiteTokens(account) || account.id === accountId)
                    .map((account) => ({ key: String(account.id), ...resolveConnectionLabel(account) })),
                },
                {
                  id: "site",
                  label: "站点",
                  value: site,
                  onChange: filters.setter("site"),
                  items: [...new Map(all.map((token) => [token.site.id, token.site.name]))].map(
                    ([id, label]) => ({ key: String(id), label, translate: false }),
                  ),
                },
                {
                  id: "group",
                  label: "分组",
                  value: group,
                  onChange: filters.setter("group"),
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
          onChange: filters.setter("view"),
          items: [
            { id: "all", label: "全部", count: countOf("all") },
            { id: "attention", label: "需要处理", count: countOf("attention") },
            { id: "disabled", label: "已停用", count: countOf("disabled") },
          ],
        }}
        searchText={({ token }) =>
          `${token.name} ${token.tokenMasked} ${token.tokenGroup ?? ""} ${token.account.username ?? ""} ${token.site.name}`
        }
        batch={(ids, drop) => {
          const picked = all.filter((token) => ids.includes(String(token.id)));
          // 启停回执只有逐项结果，下一次写入需要列表返回的 revision。
          const waiting = picked.filter(power.awaitingRead);
          // 同向的在途请求仍可并入批量，共用一份回执。
          const canSet = (enabled: boolean) => waiting.every(token => power.saving(token) && token.enabled === enabled);
          const setEnabled = (enabled: boolean) =>
            void withBatchStop(picked.length, tokenSwitch.atOnce, stop => flipPicked(power, picked, enabled, (count) => `${count} 个令牌`, drop, stop));
          return (
            <>
              <Button size="xs" variant="ghost" disabled={!canSet(true)} onClick={() => setEnabled(true)}>
                启用
              </Button>
              <Button size="xs" variant="ghost" disabled={!canSet(false)} onClick={() => setEnabled(false)}>
                停用
              </Button>
              <ConfirmButton
                size="xs"
                variant="ghost"
                disabled={action.busy || waiting.length > 0}
                title={`删除所选的 ${ids.length} 个令牌？`}
                description={picked.some(pendingCreation)
                  ? "待补全的创建记录仅删除本地记录和限制，下次同步可能自动启用对应令牌。其他令牌可能同时从站点删除。"
                  : picked.some((token) => usesManagementKey(token.site.platform))
                  ? "OpenRouter 令牌仅从本地移除，其他站点的令牌会同时从上游删除"
                  : "站点上的令牌也会一起删除，使用它们的其他程序会无法调用。删除后不能恢复。"}
                confirmLabel="删除令牌"
                onConfirm={() => {
                  void runPicked(action, picked, {
                    keyBatch: true,
                    nameOf,
                    request: (chosen, options) =>
                      api.accountTokens.batch({ targets: picked.filter(row => chosen.includes(row.id)).map(tokenTarget), action: "delete" }, options),
                    domains: TOKEN_DOMAINS,
                    message: "令牌已删除",
                    drop,
                  });
                }}
              >
                删除
              </ConfirmButton>
            </>
          );
        }}
        line={({ token }) => {
          const problem = tokenProblem(token);
          const failure = power.failure(token);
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
                {group && <span className="ml-2 @xl/paper:hidden">{group}</span>}
              </span>
            ),
            body: <TokenScope group={group} token={token} />,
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
                    disabled={token.identityStatus === "quarantined" || power.awaitingRead(token)}
                    {...power.propsOf(token)}
                  />
                )}
              </span>
            ),
            menu: menuOf(token),
            // 读到最新版本前只说明原因，回读失败时由页首重试读取列表。
            failure: failure && power.awaitingRead(token) ? { ...failure, retry: undefined } : failure,
            dim: token.enabled !== true && !problem,
            onOpen: () => open(token),
          };
        }}
      />
      <Drawers>
        {showKeys && (
          <Editor title="管理上游 Key" onClose={keysDrawer.close}>
            <ResourceFeedback loading={accounts.loading && !accounts.data} error={accounts.error} retry={() => void accounts.reload()} />
            {keyConnections.length > 0 ? (
              <OpenRouterKeys
                connections={keyConnections}
                preferred={accountId}
                Action={KeyAction}
                Input={Input}
                renderChoice={(props) => <Choice {...props} searchable label="所属连接" />}
                localSync={keySync}
              />
            ) : accounts.data && <p>没有可用的管理 Key 连接</p>}
          </Editor>
        )}
        {!showKeys && target !== undefined && (
          <TokenEditor
            key={target?.id ?? "create"}
            value={target ?? undefined}
            live={all.find((token) => token.id === target?.id)}
            problem={target ? tokenProblem(all.find((token) => token.id === target.id) ?? target) : undefined}
            readToken={target ? () => readToken(target) : undefined}
            connId={accountId ? String(accountId) : undefined}
            onClose={close}
            onCreateConnection={() => navigate(addConnectionPath())}
          />
        )}
      </Drawers>
    </div>
  );
}
