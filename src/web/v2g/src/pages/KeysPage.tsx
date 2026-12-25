import { useI18n } from "@/i18n";
import { lazy, Suspense, useEffect, useState } from "react";
import { ChartNoAxesColumn, Pencil, Power, RotateCcw, ScrollText, Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/controls";
import { useSidebar } from "@/components/ui/sidebar";
import { FacetFilter } from "@/components/shared/FacetFilter";
import { useSearchable } from "@/components/shared/useSearchable";
import { TileWall } from "@/components/shared/Ledger";
import type { RowAction } from "@/components/shared/RowMenu";
import {
  ConfirmButton,
  PageHeading,
  CreateButton,
  EmptyMessage,
  copyText,
  listStatus,
} from "@/components/shared/ManagementUi";
import {
  api,
  useDownstreamKeys,
  useResourceAction,
  type ManagementDownstreamKey,
} from "./management/resourceQueries";
import { KeyCard, keyProblem } from "./management/KeyCard";
import { ResourceFeedback } from "./management/ResourceFeedback";
import type { KeyUsageTarget } from "./management/KeyUsage";
import { useEditorParams } from "./management/useEditorParams";
const KeyEditor = lazy(() =>
  import("./management/KeyEditor").then((module) => ({
    default: module.KeyEditor,
  })),
);
const KeyStats = lazy(() =>
  import("./management/KeyStats").then((module) => ({
    default: module.KeyStats,
  })),
);
const KeyMetadata = lazy(() =>
  import("./management/KeyMetadata").then((module) => ({
    default: module.KeyMetadata,
  })),
);
const KeyUsage = lazy(() =>
  import("./management/KeyUsage").then((module) => ({
    default: module.KeyUsage,
  })),
);

type View = "all" | "attention" | "disabled";

export default function KeysPage() {
  const { t } = useI18n();
  const { isNarrow } = useSidebar();
  const resource = useDownstreamKeys();
  const action = useResourceAction();
  const { params, target, open, close } = useEditorParams(
    resource.data ?? undefined,
    ["edit", "focusKeyId"],
  );
  useEffect(() => {
    if (target !== undefined) action.clearError();
  }, [target, action.clearError]);
  const [usage, setUsage] = useState<KeyUsageTarget | null>(null);
  const [view, setView] = useState<View>("all");
  const [group, setGroup] = useState<string | null>(null);
  const [tag, setTag] = useState<string | null>(null);
  const [stats, setStats] = useState<ManagementDownstreamKey | null>(null);
  const [metadata, setMetadata] = useState<{ ids: number[]; clear: () => void } | null>(null);
  const all = resource.data ?? [];
  const groups = [...new Set(all.map((key) => key.groupName ?? ""))].sort();
  const tags = [...new Set(all.flatMap((key) => key.tags))].sort();
  const narrowed = group !== null || tag !== null;
  const searchable = useSearchable(resource.data?.length, narrowed);
  // 停用的密钥排在最后。
  const keys = all
    .filter(
      (key) =>
        (group === null || (key.groupName ?? "") === group) &&
        (tag === null || key.tags.includes(tag)),
    )
    .sort((a, b) => Number(b.enabled) - Number(a.enabled));
  const views: Record<View, ManagementDownstreamKey[]> = {
    all: keys,
    attention: keys.filter((key) => key.enabled && keyProblem(key)),
    disabled: keys.filter((key) => !key.enabled),
  };
  const rows = views[view].map((key) => ({ id: String(key.id), key }));
  const status = listStatus(resource);
  const empty = status === "ready" && all.length === 0;
  const showUsage = (name: string, apiKey: string) =>
    setUsage({ name, apiKey, title: "调用方法" });
  const readKey = async (id: number) =>
    (
      await action.run(
        (options) => api.getDownstreamKeyValue(id, options),
        [],
        "",
      )
    )?.key;
  const toggle = (key: ManagementDownstreamKey, enabled: boolean) => {
    void action.run(
      (options) => api.updateManagementDownstreamKey(key.id, { enabled }, options),
      ["downstreamKeys", "routes"],
      enabled ? "密钥已启用" : "密钥已停用",
    );
  };
  const menuOf = (key: ManagementDownstreamKey): RowAction[] => [
    ...(isNarrow
      ? [
          {
            label: key.enabled ? "停用" : "启用",
            icon: <Power />,
            disabled: action.busy,
            onSelect: () => toggle(key, !key.enabled),
          },
        ]
      : []),
    { label: "用量统计", icon: <ChartNoAxesColumn />, onSelect: () => setStats(key) },
    { label: "使用日志", icon: <ScrollText />, to: `/logs?keyId=${key.id}` },
    { label: "编辑", icon: <Pencil />, onSelect: () => open(key) },
    ...(key.usedCost > 0 || key.usedRequests > 0
      ? [
          {
            label: "重置用量",
            icon: <RotateCcw />,
            disabled: action.busy,
            confirm: {
              title: (
                <>
                  重置 <span translate="no">{key.name}</span> 的用量？
                </>
              ),
              description: "已用额度和请求次数归零，历史日志保留。重置后不能恢复。",
              confirmLabel: "重置用量",
            },
            onSelect: () => {
              void action.run(
                (options) => api.resetManagementDownstreamKeyUsage(key.id, options),
                ["downstreamKeys"],
                "用量已重置",
              );
            },
          },
        ]
      : []),
    {
      label: "删除",
      icon: <Trash2 />,
      disabled: action.busy,
      confirm: {
        title: (
          <>
            删除 <span translate="no">{key.name}</span>？
          </>
        ),
        description: "使用这把密钥的应用会立即无法调用，历史日志保留。",
        confirmLabel: "删除密钥",
      },
      onSelect: () => {
        void action.run(
          (options) => api.deleteDownstreamApiKey(key.id, options),
          ["downstreamKeys", "routes"],
          "密钥已删除",
        );
      },
    },
  ];
  return (
    <div className="space-y-5">
      <PageHeading
        title="下游密钥"
        count={resource.data?.length}
        action={
          !empty && (
            <CreateButton onClick={() => open(null)}>创建密钥</CreateButton>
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
      <TileWall
        label="密钥"
        rows={rows}
        initialQuery={params.get("q") ?? ""}
        status={status}
        hasFilters={view !== "all" || narrowed}
        resetKey={[group, tag].join()}
        onClearFilters={() => {
          setView("all");
          setGroup(null);
          setTag(null);
        }}
        filters={
          searchable && (
            <FacetFilter
              groups={[
                {
                  id: "group",
                  label: "分组",
                  value: group,
                  onChange: setGroup,
                  items: groups.map((name) =>
                    name ? { key: name, label: name, translate: false } : { key: name, label: "未分组" },
                  ),
                },
                {
                  id: "tag",
                  label: "标签",
                  value: tag,
                  onChange: setTag,
                  items: tags.map((name) => ({ key: name, label: name, translate: false })),
                },
              ]}
            />
          )
        }
        empty={
          <EmptyMessage
            title="还没有下游密钥"
            action={<Button onClick={() => open(null)}>创建密钥</Button>}
          >
            创建后填进你的应用就能调用
          </EmptyMessage>
        }
        nameOf={({ key }) => key.name}
        searchText={({ key }) =>
          `${key.name} ${key.keyMasked} ${key.groupName ?? ""} ${key.tags.join(" ")} ${key.description ?? ""} ${key.supportedModels.join(" ")}`
        }
        views={{
          label: "密钥状态",
          value: view,
          onChange: setView,
          items: [
            { id: "all", label: "全部", count: views.all.length },
            { id: "attention", label: "需要处理", count: views.attention.length },
            { id: "disabled", label: "已停用", count: views.disabled.length },
          ],
        }}
        batch={(ids, clear) => {
          const update = (
            kind: "enable" | "disable" | "resetUsage" | "delete",
            message: string,
          ) => {
            void action.run(
              (options) =>
                api.batchDownstreamApiKeys(
                  { ids: ids.map(Number), action: kind },
                  options,
                ),
              ["downstreamKeys", "routes"],
              message,
            );
          };
          return (
            <>
              <Button
                size="xs"
                variant="ghost"
                disabled={action.busy}
                onClick={() => update("enable", "密钥已启用")}
              >
                启用
              </Button>
              <Button
                size="xs"
                variant="ghost"
                disabled={action.busy}
                onClick={() => update("disable", "密钥已停用")}
              >
                停用
              </Button>
              <Button
                size="xs"
                variant="ghost"
                disabled={action.busy}
                onClick={() => setMetadata({ ids: ids.map(Number), clear })}
              >
                分组和标签
              </Button>
              <ConfirmButton
                size="xs"
                variant="ghost"
                disabled={action.busy}
                title={`重置所选的 ${ids.length} 把密钥的用量？`}
                description="已用额度和请求次数归零，历史日志保留。重置后不能恢复。"
                confirmLabel="重置用量"
                onConfirm={() => update("resetUsage", "用量已重置")}
              >
                重置用量
              </ConfirmButton>
              <ConfirmButton
                size="xs"
                variant="ghost"
                disabled={action.busy}
                title={`删除所选的 ${ids.length} 把密钥？`}
                description="使用这些密钥的应用会立即无法调用，历史日志保留。删除后不能恢复。"
                confirmLabel="删除密钥"
                onConfirm={() => update("delete", "密钥已删除")}
              >
                删除
              </ConfirmButton>
            </>
          );
        }}
        tile={({ key }, slot) => (
          <KeyCard
            value={key}
            slot={slot}
            busy={action.busy}
            menu={menuOf(key)}
            onOpen={() => open(key)}
            onCopy={() => {
              void readKey(key.id).then(async (value) => {
                // 浏览器不允许写剪贴板时，打开弹窗显示完整密钥，可以手动复制。
                if (value && !(await copyText(value, "密钥已复制")))
                  showUsage(key.name, value);
              });
            }}
            onUsage={() => {
              void readKey(key.id).then((value) => {
                if (value) showUsage(key.name, value);
              });
            }}
            control={
              <Switch
                size="sm"
                className="max-md:hidden"
                aria-label={`启用密钥 ${key.name}`}
                checked={key.enabled}
                disabled={action.busy}
                onCheckedChange={(enabled) => toggle(key, enabled)}
              />
            }
          />
        )}
      />
      <Suspense fallback={null}>
        {target !== undefined && (target !== null || resource.data !== null || resource.error !== null) && (
          <KeyEditor
            key={target?.id ?? "create"}
            value={target ?? undefined}
            defaultName={resource.data?.length === 0 ? t("默认密钥") : undefined}
            groups={groups.filter(Boolean)}
            tags={tags}
            onClose={close}
            onKeySaved={setUsage}
          />
        )}
        {stats && <KeyStats value={stats} onClose={() => setStats(null)} />}
        {metadata && (
          <KeyMetadata
            ids={metadata.ids}
            groups={groups.filter(Boolean)}
            tags={tags}
            onClose={() => setMetadata(null)}
            onSaved={() => {
              metadata.clear();
              setMetadata(null);
            }}
          />
        )}
        {usage && <KeyUsage {...usage} onClose={() => setUsage(null)} />}
      </Suspense>
    </div>
  );
}
