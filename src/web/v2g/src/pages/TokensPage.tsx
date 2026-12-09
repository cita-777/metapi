import { useI18n } from '../../../i18n';
import { lazy, Suspense, useEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Copy, Pencil, RefreshCw } from "lucide-react";
import { Badge } from "@/components/ui/primitives";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/controls";
import {
  PageHeading,
  RecordList,
  CreateButton,
  DeleteAction,
  Stats,
} from "@/components/shared/ManagementUi";
import {
  api,
  commandResult,
  useTokens,
  useResourceAction,
  type ManagementToken,
} from "./management/resourceQueries";
import { ResourceFeedback } from "./management/ResourceFeedback";
const TokenEditor = lazy(() =>
  import("./management/TokenEditor").then((module) => ({
    default: module.TokenEditor,
  })),
);

export default function TokensPage() {
  const { t } = useI18n();
  const [params] = useSearchParams();
  const accountId = Number(params.get("accountId")) || undefined;
  const resource = useTokens(accountId);
  const action = useResourceAction();
  const [edit, setEdit] = useState<ManagementToken | null | undefined>(
    params.has("create") ? null : undefined,
  );
  const tokens = resource.data ?? [];
  const rows = tokens.map((token) => ({
    ...token,
    id: String(token.id),
    serverId: token.id,
  }));
  const openedQuery = useRef("");
  useEffect(() => {
    const id = params.get("edit") ?? params.get("focusTokenId");
    if (!id || openedQuery.current === params.toString()) return;
    const selected = tokens.find((row) => String(row.id) === id);
    if (!selected) return;
    openedQuery.current = params.toString();
    setEdit(selected);
  }, [params, tokens]);
  return (
    <div className="space-y-5">
      <PageHeading
        title="账号令牌"
        description="管理上游连接的令牌、分组、默认项和 Metapi 本地模型权限。"
        action={
          <>
            <Button
              variant="secondary"
              size="sm"
              disabled={action.busy}
              onClick={() => {
                void action.run(
                  (options) =>
                    accountId
                      ? api.syncAccountTokens(accountId, options)
                      : api.syncAllAccountTokens(false, options),
                  ["tokens", "accounts", "models", "routes"],
                  "令牌同步已完成",
                );
              }}
            >
              <RefreshCw />
              同步上游令牌
            </Button>
            <CreateButton onClick={() => setEdit(null)}>创建令牌</CreateButton>
          </>
        }
      />
      <ResourceFeedback
        loading={resource.loading}
        error={resource.error ?? action.error}
        notice={action.notice}
        retry={() => {
          void resource.reload();
        }}
      />
      <Stats
        items={[
          { label: "当前令牌", value: resource.data ? tokens.length : "—" },
          {
            label: "已启用",
            value: tokens.filter((token) => token.enabled).length,
          },
          {
            label: "默认令牌",
            value: tokens.filter((token) => token.isDefault).length,
          },
          {
            label: "令牌分组",
            value: new Set(tokens.map((token) => token.tokenGroup ?? "")).size,
          },
        ]}
      />
      <RecordList
        label="令牌"
        rows={rows}
        initialQuery={params.get("q") ?? ""}
        searchText={(token) =>
          `${token.name} ${token.tokenGroup ?? ""} ${token.account.username ?? ""} ${token.site.name}`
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
                      api.batchUpdateAccountTokens(
                        { ids: ids.map(Number), action: kind },
                        options,
                      ),
                    ["tokens", "accounts", "models", "routes"],
                  );
                }}
              >
                {{ enable: "启用", disable: "停用", delete: "删除" }[kind]}
              </Button>
            ))}
          </>
        )}
        columns={[
          {
            label: "令牌",
            render: (token) => (
              <div>
                <button
                  type="button"
                  translate="no"
                  className="font-semibold text-[var(--cb-primary-ink)]"
                  onClick={() =>
                    setEdit(tokens.find((item) => item.id === token.serverId))
                  }
                >
                  {token.name}
                </button>
                <p className="cb-faint mt-1 font-mono text-xs">
                  {token.tokenMasked}
                </p>
                {token.valueStatus !== "ready" && (
                  <p className="text-xs">凭据待补全</p>
                )}
                {token.identityStatus === "quarantined" && (
                  <p className="text-xs">旧身份令牌已隔离</p>
                )}
              </div>
            ),
          },
          {
            label: "所属连接",
            render: (token) => (
              <Link
                to={`/accounts?q=${encodeURIComponent(token.account.username ?? "")}&siteId=${token.site.id}`}
                title={`${token.account.username || `${t('连接')} #${token.accountId}`} · ${token.site.name}`}
                translate="no"
                className="block max-w-48 truncate underline"
              >
                <span>
                  {token.account.username || `${t('连接')} #${token.accountId}`}
                </span>{" "}
                · <span translate="no">{token.site.name}</span>
              </Link>
            ),
          },
          {
            label: "分组",
            render: (token) => (
              <Badge
                translate={token.tokenGroup ? "no" : undefined}
                variant="secondary"
              >
                {token.tokenGroup || "默认"}
              </Badge>
            ),
          },
          {
            label: "本地模型权限",
            render: (token) =>
              token.modelAllowlist === null
                ? "沿用可路由范围"
                : `${token.modelAllowlist.length} 个模型`,
          },
          {
            label: "默认项",
            render: (token) => (
              <Switch
                aria-label={`默认令牌 ${token.name}`}
                checked={token.isDefault === true}
                disabled={
                  action.busy ||
                  !token.enabled ||
                  token.valueStatus !== "ready" ||
                  token.identityStatus === "quarantined"
                }
                onCheckedChange={(isDefault) => {
                  void action.run(
                    (options) =>
                      api.updateManagementAccountToken(
                        token.serverId,
                        { isDefault, expectedRevision: token.revision },
                        options,
                      ),
                    ["tokens", "accounts", "models", "routes"],
                  );
                }}
              />
            ),
          },
          {
            label: "操作",
            render: (token) => (
              <div className="flex gap-2 items-center">
                <Switch
                  aria-label={`启用令牌 ${token.name}`}
                  checked={token.enabled === true}
                  disabled={
                    action.busy ||
                    token.valueStatus !== "ready" ||
                    token.identityStatus === "quarantined"
                  }
                  onCheckedChange={(enabled) => {
                    void action.run(
                      (options) =>
                        api.updateManagementAccountToken(
                          token.serverId,
                          { enabled, expectedRevision: token.revision },
                          options,
                        ),
                      ["tokens", "accounts", "models", "routes"],
                    );
                  }}
                />
                <Button
                  size="icon-xs"
                  variant="ghost"
                  aria-label={`复制令牌 ${token.name}`}
                  disabled={action.busy || token.valueStatus !== "ready"}
                  onClick={() => {
                    void action.run(
                      async (options) => {
                        const result = commandResult(
                          await api.getAccountTokenValue(
                            token.serverId,
                            options,
                          ),
                        );
                        if (typeof result.token !== "string")
                          throw new Error("服务器未返回完整令牌");
                        await navigator.clipboard.writeText(result.token);
                        return { success: true };
                      },
                      [],
                      "令牌已复制",
                    );
                  }}
                >
                  <Copy />
                </Button>
                <Button
                  size="icon-xs"
                  variant="ghost"
                  aria-label={`编辑令牌 ${token.name}`}
                  onClick={() =>
                    setEdit(tokens.find((item) => item.id === token.serverId))
                  }
                >
                  <Pencil />
                </Button>
                <DeleteAction
                  title={token.name}
                  description="先删除上游令牌；上游失败时保留本地记录。"
                  onConfirm={() => {
                    void action.run(
                      (options) =>
                        api.deleteAccountToken(token.serverId, options),
                      ["tokens", "accounts", "models", "routes"],
                      "令牌已删除",
                    );
                  }}
                />
              </div>
            ),
          },
        ]}
      />
      {edit !== undefined && (
        <Suspense fallback={null}>
          <TokenEditor
            value={edit ?? undefined}
            connId={accountId ? String(accountId) : undefined}
            onClose={() => setEdit(undefined)}
          />
        </Suspense>
      )}
    </div>
  );
}
