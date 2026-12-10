import { EnumLabel, ProviderLabel } from '@/components/shared/EnumLabel';
import { formatCompactUsd, formatUsd, formatDurationMs } from '../../../../domain/displayFormat';
import { lazy, Suspense, useEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Pencil, RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/controls";
import { Textarea } from "@/components/ui/primitives";
import {
  PageHeading,
  Stats,
  RecordList,
  StatusBadge,
  CreateButton,
  Choice,
  DeleteAction,
  Editor,
  Field,
} from "@/components/shared/ManagementUi";
import { useDomainResource } from "@/app/domainResources";
import {
  api,
  commandResult,
  commandWarnings,
  formatMoney,
  useAccounts,
  useResourceAction,
  type ManagementAccount,
} from "./resourceQueries";
import { ResourceFeedback } from "./ResourceFeedback";
import { OAuthTools, type EditableRouteUnit } from "./OAuthTools";
const ConnectionEditor = lazy(() =>
  import("./ConnectionEditor").then((module) => ({
    default: module.ConnectionEditor,
  })),
);

function AccountModels({
  account,
  onClose,
}: {
  account: ManagementAccount;
  onClose: () => void;
}) {
  const resource = useDomainResource(
    ["accounts", "models"],
    (signal) => api.getManagementAccountModels(account.id, { signal }),
    { resourceKey: account.id },
  );
  const action = useResourceAction();
  const [input, setInput] = useState("");
  return (
    <Editor
      title="账号模型"
      description="发现项由上游维护；手工项可以补录或移除。"
      onClose={onClose}
    >
      <p translate="no" className="text-sm font-semibold">
        {account.displayName}
      </p>
      <ResourceFeedback
        loading={resource.loading}
        error={resource.error ?? action.error}
        notice={action.notice}
      />
      <Field label="补录模型" hint="每行一个实际模型名。">
        <Textarea
          value={input}
          onChange={(event) => setInput(event.target.value)}
        />
      </Field>
      <Button
        disabled={action.busy || !input.trim()}
        onClick={() => {
          void action
            .run(
              (options) =>
                api.addAccountAvailableModels(
                  account.id,
                  input
                    .split("\n")
                    .map((model) => model.trim())
                    .filter(Boolean),
                  options,
                ),
              ["accounts", "models", "routes"],
              "手工模型已保存",
            )
            .then((result) => {
              if (result) setInput("");
            });
        }}
      >
        添加手工模型
      </Button>
      <Button
        disabled={action.busy}
        variant="secondary"
        onClick={() => {
          void action.run(
            (options) =>
              api.refreshAccountCoverage(
                account.id,
                account.identityRevision,
                options,
              ),
            ["accounts", "tokens", "models", "routes"],
            "模型发现已完成",
          );
        }}
      >
        重新发现模型
      </Button>
      <div className="space-y-3">
        {resource.data?.models.map((model) => (
          <div
            key={model.name}
            className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--cb-line)] py-2"
          >
            <div>
              <p translate="no" className="text-sm">
                {model.name}
              </p>
              <p className="text-xs text-muted-foreground">
                {model.isManual ? "手工补录" : "上游发现"} ·{" "}
                {model.latencyMs === null
                  ? "未测量延迟"
                  : formatDurationMs(model.latencyMs)}
                {model.disabled ? " · 站点已禁用" : ""}
              </p>
            </div>
            {model.isManual && (
              <Button
                size="xs"
                variant="secondary"
                disabled={action.busy}
                onClick={() => {
                  void action.run(
                    (options) =>
                      api.removeAccountManualModels(
                        account.id,
                        [model.name],
                        options,
                      ),
                    ["accounts", "models", "routes"],
                    "手工模型已移除",
                  );
                }}
              >
                移除
              </Button>
            )}
          </div>
        ))}
      </div>
    </Editor>
  );
}

export function ConnectionWorkspace({ oauth = false }: { oauth?: boolean }) {
  const resource = useAccounts();
  const [offset, setOffset] = useState(0);
  const oauthResource = useDomainResource(
    ["oauth", "accounts"],
    (signal) =>
      api.getManagementOAuthConnections({ limit: 100, offset }, { signal }),
    { enabled: oauth, resourceKey: offset },
  );
  const action = useResourceAction();
  const [params] = useSearchParams();
  const siteId = params.get("siteId");
  const [edit, setEdit] = useState<ManagementAccount | null | undefined>(
    params.has("create") ? null : undefined,
  );
  const [models, setModels] = useState<ManagementAccount | null>(null);
  const [toolIds, setToolIds] = useState<number[] | null>(null);
  const [routeUnit, setRouteUnit] = useState<EditableRouteUnit | null>(null);
  const [status, setStatus] = useState("all");
  const accounts = [...(resource.data?.accounts ?? [])].sort(
    (left, right) =>
      Number(right.isPinned) - Number(left.isPinned) ||
      left.sortOrder - right.sortOrder ||
      left.id - right.id,
  );
  const oauthById = new Map(
    oauthResource.data?.items.map((connection) => [
      connection.accountId,
      connection,
    ]),
  );
  const matching = accounts.filter(
    (account) =>
      (!oauth || oauthById.has(account.id)) &&
      (!siteId || String(account.siteId) === siteId) &&
      (status === "all" || account.status === status),
  );
  const rows = matching.map((account) => ({
    ...account,
    id: String(account.id),
    serverId: account.id,
  }));
  const openedQuery = useRef("");
  useEffect(() => {
    const id = params.get("edit") ?? params.get("focusAccountId");
    if (!id || openedQuery.current === params.toString()) return;
    const selected = accounts.find((row) => String(row.id) === id);
    if (!selected) return;
    openedQuery.current = params.toString();
    setEdit(selected);
  }, [params, accounts]);
  const selectedAccount = (id: number) =>
    accounts.find((account) => account.id === id);
  const refresh = (ids: number[]) =>
    action.run(
      async (options) => {
        if (oauth)
          return api.refreshOAuthConnectionQuotaBatch(
            ids.slice(0, 100),
            options,
          );
        const results: Array<{ id: number; message: string }> = [];
        for (const id of ids) {
          try {
            const result = commandResult(
              await api.refreshAccountHealth(
                { accountId: id, wait: true },
                options,
              ),
            );
            for (const message of commandWarnings(result))
              results.push({ id, message });
          } catch (error) {
            if (options.signal?.aborted) throw error;
            results.push({
              id,
              message: error instanceof Error ? error.message : "刷新失败",
            });
          }
        }
        return { success: true, failedItems: results };
      },
      ["accounts", "oauth", "models", "routes"],
      oauth ? "额度刷新已完成" : "连接健康刷新已完成",
    );
  return (
    <div className="space-y-5">
      <PageHeading
        title={oauth ? "OAuth 管理" : "连接管理"}
        description={
          oauth
            ? "管理提供商授权、实际额度和路由参与；授权结果由服务器确认。"
            : "统一管理 API Key、账号与 OAuth 连接，管理状态与运行健康分别显示。"
        }
        action={
          <>
            {oauth && (
              <Button
                variant="secondary"
                size="sm"
                onClick={() => setToolIds([])}
              >
                导入 / 路由单元
              </Button>
            )}
            <Button
              variant="secondary"
              size="sm"
              disabled={action.busy || rows.length === 0}
              onClick={() => {
                void refresh(rows.map((account) => account.serverId));
              }}
            >
              <RefreshCw />
              {oauth ? "刷新当前页额度" : "刷新当前筛选健康"}
            </Button>
            <CreateButton onClick={() => setEdit(null)}>
              {oauth ? "添加 OAuth 连接" : "添加连接"}
            </CreateButton>
          </>
        }
      />
      <ResourceFeedback
        loading={resource.loading || oauthResource.loading}
        error={resource.error ?? oauthResource.error ?? action.error}
        notice={action.notice}
        retry={() => {
          void resource.reload({ forceRefresh: true });
          if (oauth) void oauthResource.reload();
        }}
      />
      <Stats
        items={[
          {
            label: oauth ? "授权连接总数" : "当前连接",
            value: oauth
              ? (oauthResource.data?.total ?? "—")
              : resource.data
                ? rows.length
                : "—",
          },
          {
            label: "已启用连接",
            value: rows.filter((account) => account.status === "active").length,
          },
          {
            label: "已测账户余额",
            value: formatCompactUsd(
              rows.some((account) => account.balance !== null)
                ? rows.reduce((sum, account) => sum + (account.balance ?? 0), 0)
                : null,
            ),
            title: rows.some((account) => account.balance !== null) ? formatUsd(rows.reduce((sum, account) => sum + (account.balance ?? 0), 0), { exact: true }) : undefined,
            hint: "只合计有余额测量记录的连接",
          },
          {
            label: oauth ? "当前页提供商" : "模型可用记录",
            value: oauth
              ? new Set(rows.map((account) => account.oauthProvider)).size
              : rows.reduce((sum, account) => sum + account.modelCount, 0),
          },
        ]}
      />
      <RecordList
        label="连接"
        initialQuery={params.get("q") ?? ""}
        rows={rows}
        searchText={(account) =>
          `${account.id} ${account.displayName} ${account.site.name} ${account.oauthProvider ?? ""} ${account.note}`
        }
        filters={
          <Choice
            label="连接状态"
            value={status}
            onChange={setStatus}
            options={[
              { value: "all", label: "全部状态" },
              { value: "active", label: "已启用" },
              { value: "disabled", label: "已停用" },
              { value: "expired", label: "凭据已失效" },
            ]}
          />
        }
        batch={(ids) => (
          <>
            {(["enable", "disable", "delete"] as const).map((kind) => (
              <Button
                key={kind}
                size="xs"
                variant="secondary"
                disabled={action.busy}
                onClick={() => {
                  void action.run(
                    (options) =>
                      api.batchUpdateAccounts(
                        { ids: ids.map(Number), action: kind },
                        options,
                      ),
                    ["accounts", "oauth", "tokens", "models", "routes"],
                  );
                }}
              >
                {{ enable: "启用", disable: "停用", delete: "删除" }[kind]}
              </Button>
            ))}
            <Button
              size="xs"
              variant="secondary"
              disabled={action.busy}
              onClick={() => {
                void refresh(ids.map(Number));
              }}
            >
              {oauth ? "刷新所选额度" : "刷新所选健康"}
            </Button>
            {oauth && (
              <Button
                size="xs"
                variant="secondary"
                onClick={() => setToolIds(ids.map(Number))}
              >
                设置路由单元
              </Button>
            )}
          </>
        )}
        columns={[
          {
            label: "连接 / 站点",
            render: (account) => (
              <button
                type="button"
                onClick={() => setEdit(selectedAccount(account.serverId))}
                className="max-w-60 cursor-pointer text-left"
              >
                <span
                  translate="no"
                  className="block truncate font-semibold text-[var(--cb-primary-ink)]"
                >
                  {account.displayName}
                </span>
                <span
                  translate="no"
                  className="cb-faint block truncate text-xs"
                >
                  {account.site.name}
                </span>
              </button>
            ),
          },
          {
            label: oauth ? "提供商 / 额度" : "类型",
            render: (account) => {
              const connection = oauthById.get(account.serverId);
              if (!oauth)
                return account.oauthProvider
                  ? <>OAuth · <ProviderLabel value={account.oauthProvider} /></>
                  : <EnumLabel kind="credentialMode" value={account.credentialMode} />;
              return (
                <div className="text-xs">
                  <p><ProviderLabel value={account.oauthProvider} /></p>
                  <p className="mt-1">
                    {connection?.quota?.status === "supported"
                      ? `5h 剩余 ${connection.quota.windows.fiveHour.remaining ?? "未知"} · 7d 剩余 ${connection.quota.windows.sevenDay.remaining ?? "未知"}`
                      : connection?.quota?.status === "error"
                        ? (connection.quota.lastError ?? "额度查询失败")
                        : "提供商不提供额度窗口"}
                  </p>
                </div>
              );
            },
          },
          {
            label: "模型 / 令牌",
            render: (account) => (
              <div>
                <button
                  className="text-sm underline"
                  onClick={() =>
                    setModels(selectedAccount(account.serverId) ?? null)
                  }
                >
                  {account.modelCount} 个模型
                </button>
                <Link
                  className="mt-1 block text-xs text-[var(--cb-primary-ink)] underline"
                  to={`/tokens?accountId=${account.id}`}
                >
                  管理令牌
                </Link>
                {oauthById.get(account.serverId)?.routeUnit && (
                  <Button
                    variant="ghost"
                    size="xs"
                    onClick={() => {
                      const unit = oauthById.get(account.serverId)!.routeUnit!;
                      const id = unit.id ?? unit.routeUnitId;
                      if (id)
                        setRouteUnit({
                          id,
                          name: unit.name,
                          strategy: unit.strategy,
                        });
                    }}
                  >
                    编辑路由单元
                  </Button>
                )}
              </div>
            ),
          },
          {
            label: "余额 / 健康",
            render: (account) => (
              <div className="text-xs tabular-nums">
                {formatMoney(account.balance)}
                <span className="mt-1 block text-muted-foreground">
                  {account.runtimeHealth.reason}
                </span>
                {account.capabilities.canRefreshBalance && (
                  <Button
                    variant="ghost"
                    size="xs"
                    disabled={action.busy}
                    onClick={() => {
                      void action.run(
                        (options) =>
                          api.refreshBalance(account.serverId, options),
                        ["accounts", "sites"],
                        "余额已刷新",
                      );
                    }}
                  >
                    刷新余额
                  </Button>
                )}
              </div>
            ),
          },
          {
            label: "管理状态",
            render: (account) => (
              <StatusBadge
                status={
                  account.status === "active"
                    ? "ok"
                    : account.status === "expired"
                      ? "error"
                      : "off"
                }
              />
            ),
          },
          {
            label: "操作",
            render: (account) => (
              <div className="flex items-center gap-2">
                <Switch
                  aria-label={`启用连接 ${account.displayName}`}
                  checked={account.status === "active"}
                  disabled={action.busy}
                  onCheckedChange={(enabled) => {
                    void action.run(
                      (options) =>
                        api.updateManagementAccount(
                          account.serverId,
                          { status: enabled ? "active" : "disabled" },
                          options,
                        ),
                      ["accounts", "oauth", "models", "routes"],
                    );
                  }}
                />
                <Button
                  variant="ghost"
                  size="icon-xs"
                  aria-label={`编辑连接 ${account.displayName}`}
                  onClick={() => setEdit(selectedAccount(account.serverId))}
                >
                  <Pencil />
                </Button>
                <DeleteAction
                  title={account.displayName}
                  description="移除连接及关联令牌和路由通道，历史日志保留。"
                  onConfirm={() => {
                    void action.run(
                      (options) =>
                        account.oauthProvider
                          ? api.deleteOAuthConnection(account.serverId, options)
                          : api.deleteAccount(account.serverId, options),
                      [
                        "accounts",
                        "oauth",
                        "sites",
                        "tokens",
                        "models",
                        "routes",
                      ],
                      "连接已删除",
                    );
                  }}
                />
              </div>
            ),
          },
        ]}
      />
      {oauth && (
        <div className="flex items-center justify-end gap-3">
          <Button
            variant="secondary"
            disabled={offset === 0}
            onClick={() => setOffset(Math.max(0, offset - 100))}
          >
            上一批
          </Button>
          <span className="text-sm">
            {offset + 1}–{offset + (oauthResource.data?.items.length ?? 0)} /{" "}
            {oauthResource.data?.total ?? 0}
          </span>
          <Button
            variant="secondary"
            disabled={offset + 100 >= (oauthResource.data?.total ?? 0)}
            onClick={() => setOffset(offset + 100)}
          >
            下一批
          </Button>
        </div>
      )}
      {edit !== undefined && (
        <Suspense fallback={null}>
          <ConnectionEditor
            value={edit ?? undefined}
            oauth={oauth}
            siteId={siteId ?? undefined}
            onClose={() => setEdit(undefined)}
          />
        </Suspense>
      )}
      {models && (
        <AccountModels account={models} onClose={() => setModels(null)} />
      )}
      {toolIds && (
        <OAuthTools selectedIds={toolIds} onClose={() => setToolIds(null)} />
      )}
      {routeUnit && (
        <OAuthTools
          key={routeUnit.id}
          selectedIds={[]}
          unit={routeUnit}
          onClose={() => setRouteUnit(null)}
        />
      )}
    </div>
  );
}
