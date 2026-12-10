import { formatCompactUsd, formatUsd, formatInteger, formatDateTimeLocal } from '../../../domain/displayFormat';
import { lazy, Suspense, useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Copy, Pencil, RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Switch, Progress } from "@/components/ui/controls";
import {
  PageHeading,
  RecordList,
  CreateButton,
  DeleteAction,
  Stats,
} from "@/components/shared/ManagementUi";
import {
  api,
  formatMoney,
  useDownstreamKeys,
  useResourceAction,
  type ManagementDownstreamKey,
} from "./management/resourceQueries";
import { ResourceFeedback } from "./management/ResourceFeedback";
const KeyEditor = lazy(() =>
  import("./management/KeyEditor").then((module) => ({
    default: module.KeyEditor,
  })),
);

export default function KeysPage() {
  const resource = useDownstreamKeys();
  const action = useResourceAction();
  const [params] = useSearchParams();
  const [edit, setEdit] = useState<ManagementDownstreamKey | null | undefined>(
    params.has("create") ? null : undefined,
  );
  const keys = resource.data ?? [];
  const rows = keys.map((key) => ({
    ...key,
    id: String(key.id),
    serverId: key.id,
  }));
  const openedQuery = useRef("");
  useEffect(() => {
    const id = params.get("edit") ?? params.get("focusKeyId");
    if (!id || openedQuery.current === params.toString()) return;
    const selected = keys.find((row) => String(row.id) === id);
    if (!selected) return;
    openedQuery.current = params.toString();
    setEdit(selected);
  }, [params, keys]);
  return (
    <div className="space-y-5">
      <PageHeading
        title="下游密钥"
        description="给应用分配独立密钥，控制模型权限、使用额度和启停状态。"
        action={
          <>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => {
                void resource.reload();
              }}
            >
              <RefreshCw />
              刷新
            </Button>
            <CreateButton onClick={() => setEdit(null)}>创建密钥</CreateButton>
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
          { label: "全部密钥", value: resource.data ? keys.length : "—" },
          {
            label: "已启用",
            value: resource.data
              ? keys.filter((key) => key.enabled).length
              : "—",
          },
          {
            label: "累计消费",
            title: resource.data ? formatUsd(keys.reduce((sum, key) => sum + key.usedCost, 0), { exact: true }) : undefined,
            value: resource.data
              ? formatCompactUsd(keys.reduce((sum, key) => sum + key.usedCost, 0))
              : "—",
          },
          {
            label: "接近额度上限",
            value: keys.filter(
              (key) =>
                key.maxCost !== null &&
                (key.maxCost === 0 || key.usedCost / key.maxCost >= 0.8),
            ).length,
          },
        ]}
      />
      <RecordList
        label="密钥"
        rows={rows}
        initialQuery={params.get("q") ?? ""}
        searchText={(key) =>
          `${key.name} ${key.keyMasked} ${key.groupName ?? ""} ${key.tags.join(" ")}`
        }
        batch={(ids) => (
          <>
            {(["enable", "disable", "resetUsage", "delete"] as const).map(
              (kind) => (
                <Button
                  key={kind}
                  size="xs"
                  variant="secondary"
                  disabled={action.busy}
                  onClick={() => {
                    void action.run(
                      (options) =>
                        api.batchDownstreamApiKeys(
                          { ids: ids.map(Number), action: kind },
                          options,
                        ),
                      ["downstreamKeys", "routes"],
                    );
                  }}
                >
                  {
                    {
                      enable: "启用",
                      disable: "停用",
                      resetUsage: "重置用量",
                      delete: "删除",
                    }[kind]
                  }
                </Button>
              ),
            )}
          </>
        )}
        columns={[
          {
            label: "密钥名称",
            render: (key) => (
              <button
                type="button"
                className="cursor-pointer text-left"
                onClick={() =>
                  setEdit(keys.find((item) => item.id === key.serverId))
                }
              >
                <span
                  translate="no"
                  className="block font-semibold text-[var(--cb-primary-ink)]"
                >
                  {key.name}
                </span>
                <span className="cb-faint mt-1 block font-mono text-xs">
                  {key.keyMasked}
                </span>
              </button>
            ),
          },
          {
            label: "使用额度",
            render: (key) => (
              <div className="min-w-32 space-y-2 text-xs">
                <span title={`${formatUsd(key.usedCost, { exact: true })} / ${key.maxCost === null ? '∞' : formatUsd(key.maxCost, { exact: true })}`}>
                  {formatMoney(key.usedCost)} /{" "}
                  {key.maxCost === null ? "不限" : formatMoney(key.maxCost)}
                </span>
                <Progress
                  aria-label="消费额度使用率"
                  value={
                    key.maxCost === null
                      ? 0
                      : key.maxCost === 0
                        ? 100
                        : Math.min(100, (key.usedCost / key.maxCost) * 100)
                  }
                />
                {key.maxCost !== null && key.usedCost >= key.maxCost && (
                  <span>额度已耗尽</span>
                )}
                <p>
                  {formatInteger(key.usedRequests)} / {key.maxRequests === null ? '不限' : formatInteger(key.maxRequests)} 次请求
                </p>
              </div>
            ),
          },
          {
            label: "模型权限",
            render: (key) =>
              key.supportedModels.length
                ? `${key.supportedModels.length} 条模型规则`
                : key.allowedRouteIds.length
                  ? `${key.allowedRouteIds.length} 条路由`
                  : "不限",
          },
          {
            label: "最近使用",
            render: (key) => (
              <span className="text-xs">{key.lastUsedAt ? formatDateTimeLocal(key.lastUsedAt) : '从未使用'}</span>
            ),
          },
          {
            label: "操作",
            render: (key) => (
              <div className="flex items-center gap-2">
                <Switch
                  aria-label={`启用密钥 ${key.name}`}
                  checked={key.enabled}
                  disabled={action.busy}
                  onCheckedChange={(enabled) => {
                    void action.run(
                      (options) =>
                        api.updateManagementDownstreamKey(
                          key.serverId,
                          { enabled },
                          options,
                        ),
                      ["downstreamKeys", "routes"],
                    );
                  }}
                />
                <Button
                  size="icon-xs"
                  variant="ghost"
                  aria-label={`复制密钥 ${key.name}`}
                  disabled={action.busy}
                  onClick={() => {
                    void action.run(
                      async (options) => {
                        const result = await api.getDownstreamKeyValue(
                          key.serverId,
                          options,
                        );
                        await navigator.clipboard.writeText(result.key);
                        return { success: true };
                      },
                      [],
                      "密钥已复制",
                    );
                  }}
                >
                  <Copy />
                </Button>
                <Button
                  size="icon-xs"
                  variant="ghost"
                  aria-label={`编辑密钥 ${key.name}`}
                  onClick={() =>
                    setEdit(keys.find((item) => item.id === key.serverId))
                  }
                >
                  <Pencil />
                </Button>
                <Button
                  size="xs"
                  variant="ghost"
                  disabled={action.busy}
                  onClick={() => {
                    void action.run(
                      (options) =>
                        api.resetManagementDownstreamKeyUsage(
                          key.serverId,
                          options,
                        ),
                      ["downstreamKeys"],
                      "用量已重置",
                    );
                  }}
                >
                  重置用量
                </Button>
                <DeleteAction
                  title={key.name}
                  description="删除后调用将被拒绝，历史使用日志保留。"
                  onConfirm={() => {
                    void action.run(
                      (options) =>
                        api.deleteDownstreamApiKey(key.serverId, options),
                      ["downstreamKeys", "routes"],
                      "密钥已删除",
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
          <KeyEditor
            value={edit ?? undefined}
            onClose={() => setEdit(undefined)}
          />
        </Suspense>
      )}
    </div>
  );
}
