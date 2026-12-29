import { resetUsage, singleKey, withBatchStop } from "./management/keyActions";
import { useI18n } from "@/i18n";
import { lazy, useMemo, useState } from "react";
import { ChartNoAxesColumn, Power, RotateCcw, ScrollText, Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/controls";
import { useSidebar } from "@/components/ui/sidebar";
import { useDomainResource } from "@/app/domainResources";
import { useAddressQuery, useFilters } from "@/components/shared/address";
import { Drawers } from "@/components/shared/Drawers";
import { FacetFilter } from "@/components/shared/FacetFilter";
import { useSearchable } from "@/components/shared/useSearchable";
import { inTurn } from "@/components/shared/inTurn";
import { TileWallWithSearch } from "@/components/shared/Ledger";
import type { RowAction } from "@/components/shared/RowMenu";
import { flipPicked, useSwitches } from "@/components/shared/useSwitches";
import {
  Choice,
  ConfirmButton,
  PageHeading,
  CreateButton,
  EmptyMessage,
  listStatus,
} from "@/components/shared/ManagementUi";
import {
  api,
  readKeyValue,
  runPicked,
  useDownstreamKeys,
  useResourceAction,
  type ManagementDownstreamKey,
} from "./management/resourceQueries";
import type { TrendRange } from "./management/keyTrend";
import { keySearchText, matchesTags, parseKeySearch, tagNames } from "./management/keySearch";
import { KeySummary } from "./management/KeySummary";
import { CONFIRM_KEY_NAME, KeyCard } from "./management/KeyCard";
import { KEY_DOMAINS, keyProblem, keySwitch } from "./management/keyState";
import { ResourceFeedback } from "./management/ResourceFeedback";
import type { KeyUsageTarget } from "./management/KeyUsage";
import { useEditorParams } from "./management/useEditorParams";
const KeyEditor = lazy(() =>
  import("./management/KeyEditor").then((module) => ({
    default: module.KeyEditor,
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

const FILTERS = {
  view: ["all", "attention", "disabled", "enabled"],
  // 没有分组的写成空字符串，和“没有筛选”分开。
  group: null,
  tag: null,
  tags: null,
  tagMatch: ["any", "all"],
} as const;
type View = (typeof FILTERS.view)[number];

/** 还没读到数据时用同一个空数组，开关按它换没换来判断有没有读到新的。 */
const NO_KEYS: ManagementDownstreamKey[] = [];

const inView: Record<View, (key: ManagementDownstreamKey) => boolean> = {
  all: () => true,
  enabled: (key) => key.enabled,
  attention: (key) => key.enabled && keyProblem(key) !== "",
  disabled: (key) => !key.enabled,
};

// 单个标签沿用 ?tag=，多选时用数组保留名称中的逗号等字符。
function selectedTags(tag: string | null, tags: string | null): string[] {
  if (tags) {
    try {
      const values: unknown = JSON.parse(tags);
      if (Array.isArray(values) && values.every((name) => typeof name === "string")) return values;
    } catch { /* 无效地址回到单个标签 */ }
  }
  return tag === null ? [] : [tag];
}

export default function KeysPage() {
  const { t } = useI18n();
  const { isNarrow } = useSidebar();
  const resource = useDownstreamKeys();
  const action = useResourceAction({ floating: true });
  const filters = useFilters(FILTERS);
  const { view, group, tag, tags: encodedTags, tagMatch } = filters.values;
  const search = useAddressQuery();
  const { inlineTags, matches: matchesText } = useMemo(() => parseKeySearch(search.needle), [search.needle]);
  const [range, setRange] = useState<TrendRange>("24h");
  const [summarize, setSummarize] = useState(false);
  const power = useSwitches<ManagementDownstreamKey>({
    ...keySwitch,
    rows: resource.data ?? NO_KEYS,
    view: filters.place,
  });
  const all = power.rows;
  const { target, open, create, close } = useEditorParams(
    resource.data ? all : undefined,
    ["edit", "focusKeyId", "stats"],
  );
  // 里面有完整的密钥，只留在内存里，不能写进地址。
  const [usage, setUsage] = useState<KeyUsageTarget | null>(null);
  const [metadata, setMetadata] = useState<{
    keys: readonly ManagementDownstreamKey[];
    drop: (ids: readonly string[]) => void;
  } | null>(null);
  const groups = [...new Set(all.map((key) => key.groupName ?? ""))].sort();
  const labels = tagNames(all.flatMap((key) => key.tags));
  const tags = [...labels.values()].sort();
  const canFilterByTag = tags.length > 0 && all.some((key) => tagNames(key.tags).size < tags.length);
  const checkedTags = tagNames(selectedTags(tag, encodedTags));
  const selected = [...checkedTags].map(([id, name]) => labels.get(id) ?? name);
  const activeTags = [...tagNames([...selected, ...inlineTags]).keys()];
  // “任一标签”下输入的标签能补充勾选项，不能提前排除只匹配输入标签的密钥。
  const filterTags = inlineTags.length > 0 && tagMatch === "any" ? [] : [...checkedTags.keys()];
  const routes = useDomainResource(["routes"], (signal) => api.routes.choices({ signal }), {
    enabled: !!matchesText && all.some((key) => key.allowedRouteIds.length > 0),
  });
  const routeNames = useMemo(() => new Map(
    routes.data?.map((route) => [route.id, route.displayName || route.modelPattern]),
  ), [routes.data]);
  const searchable = useSearchable(resource.data?.length, filters.narrowed);
  // 停用的密钥排在最后。刚拨过的留在原处，换筛选以后才重新归位。
  const keys = all
    .filter(
      (key) =>
        (group === null || (key.groupName ?? "") === group) &&
        matchesTags(key, filterTags, tagMatch),
    )
    .sort((a, b) => Number(power.placed(b).enabled) - Number(power.placed(a).enabled));
  const countOf = (id: View) => keys.filter((key) => inView[id](key)).length;
  const rows = keys
    .filter((key) => inView[view](power.placed(key)))
    .map((key) => ({ id: String(key.id), key }));
  const status = listStatus(resource);
  const empty = status === "ready" && all.length === 0;
  const menuOf = (key: ManagementDownstreamKey): RowAction[] => [
    ...(isNarrow
      ? [
          {
            label: key.enabled ? "停用" : "启用",
            icon: <Power />,
            onSelect: () => void power.set(key, !key.enabled),
          },
        ]
      : []),
    { label: "用量与设置", icon: <ChartNoAxesColumn />, onSelect: () => open(key) },
    { label: "使用日志", icon: <ScrollText />, to: `/logs?keyId=${key.id}` },
    ...(key.usedCost > 0 || key.usedRequests > 0
      ? [
          {
            label: "重置用量",
            icon: <RotateCcw />,
            disabled: action.busy,
            confirm: {
              title: (
                <>
                  重置 <span translate="no" className={CONFIRM_KEY_NAME}>{key.name}</span> 的用量？
                </>
              ),
              description: "已用额度和请求次数归零，历史日志保留。重置后不能恢复。",
              confirmLabel: "重置用量",
            },
            onSelect: () => {
              void action.run(
                (options) => inTurn(() => resetUsage(key.id, options)),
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
            删除 <span translate="no" className={CONFIRM_KEY_NAME}>{key.name}</span>？
          </>
        ),
        description: "使用这把密钥的应用会立即无法调用，历史日志保留。",
        confirmLabel: "删除密钥",
      },
      onSelect: () => {
        void action.run(
          (options) => inTurn(() => singleKey(api.downstreamKeys.batch({ ids: [key.id], action: "delete" }, options))),
          KEY_DOMAINS,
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
            <>
              {all.length > 0 && <Button variant="secondary" size="sm" aria-pressed={summarize} onClick={() => setSummarize(!summarize)}>
                <ChartNoAxesColumn />用量汇总
              </Button>}
              <CreateButton onClick={() => create()}>创建密钥</CreateButton>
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
      <ResourceFeedback error={routes.error} retry={() => void routes.reload()} />
      <TileWallWithSearch
        label="密钥"
        alwaysShowSearch
        rows={rows}
        summary={summarize ? (matched) => <KeySummary ids={matched.map(({ key }) => key.id)} range={range} onRangeChange={setRange} /> : undefined}
        status={status}
        hasFilters={filters.narrowed}
        onClearFilters={filters.clear}
        filters={
          (searchable || canFilterByTag || inlineTags.length > 0) && (
            <FacetFilter
              groups={[
                {
                  id: "group",
                  label: "分组",
                  value: group,
                  onChange: filters.setter("group"),
                  items: groups.map((name) =>
                    name ? { key: name, label: name, translate: false } : { key: name, label: "未分组" },
                  ),
                },
                {
                  id: "tag",
                  label: "标签",
                  multiple: true,
                  showSingle: canFilterByTag,
                  value: selected,
                  onChange: (values) => filters.set({
                    tag: values.length === 1 ? values[0]! : null,
                    tags: values.length > 1 ? JSON.stringify(values) : null,
                    tagMatch: tagNames([...values, ...inlineTags]).size > 1 ? tagMatch : "any",
                  }),
                  items: tags.map((name) => ({ key: name, label: name, translate: false })),
                },
              ]}
              controls={activeTags.length > 1 ? [{
                id: "match",
                label: "标签匹配",
                value: tagMatch === "all" ? t("全部标签") : null,
                onClear: () => filters.set({ tagMatch: "any" }),
                control: <Choice
                  tiles
                  label="标签匹配"
                  value={tagMatch}
                  onChange={filters.setter("tagMatch")}
                  options={[
                    { value: "any", label: "任一标签" },
                    { value: "all", label: "全部标签" },
                  ]}
                />,
              }] : []}
            />
          )
        }
        empty={
          <EmptyMessage
            title="还没有下游密钥"
            action={<Button onClick={() => create()}>创建密钥</Button>}
          >
            创建后填进你的应用就能调用
          </EmptyMessage>
        }
        nameOf={({ key }) => key.name}
        search={{
          ...search,
          matches: inlineTags.length > 0
            ? ({ key }) => matchesTags(key, activeTags, tagMatch)
            : matchesText ? ({ key }) => matchesText(keySearchText(key, routeNames)) : undefined,
        }}
        views={{
          label: "密钥状态",
          value: view,
          onChange: filters.setter("view"),
          items: [
            { id: "all", label: "全部", count: countOf("all") },
            { id: "enabled", label: "已启用", count: countOf("enabled") },
            { id: "attention", label: "需要处理", count: countOf("attention") },
            { id: "disabled", label: "已停用", count: countOf("disabled") },
          ],
        }}
        batch={(ids, drop) => {
          const picked = all.filter((key) => ids.includes(String(key.id)));
          const setEnabled = (enabled: boolean) =>
            void withBatchStop(picked.length, keySwitch.atOnce, stop => flipPicked(power, picked, enabled, (count) => `${count} 把密钥`, drop, stop));
          const update = (kind: "resetUsage" | "delete", message: string) =>
            void runPicked(action, picked, {
              keyBatch: true,
              nameOf: keySwitch.nameOf,
              request: (chosen, options) => api.downstreamKeys.batch({ ids: chosen, action: kind }, options),
              domains: KEY_DOMAINS,
              message,
              drop,
            });
          return (
            <>
              <Button size="xs" variant="ghost" onClick={() => setEnabled(true)}>
                启用
              </Button>
              <Button size="xs" variant="ghost" onClick={() => setEnabled(false)}>
                停用
              </Button>
              <Button size="xs" variant="ghost" onClick={() => setMetadata({ keys: picked, drop })}>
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
        openId={target?.id}
        tile={({ key }, slot) => (
          <KeyCard
            value={key}
            slot={slot}
            menu={menuOf(key)}
            failure={power.failure(key)}
            readKey={() => readKeyValue(key.id)}
            onOpen={() => open(key)}
            onUsage={(apiKey) => setUsage({ name: key.name, title: "调用方法", apiKey, saved: key })}
            control={
              <Switch
                size="sm"
                className="max-md:hidden"
                aria-label={`启用密钥 ${key.name}`}
                {...power.propsOf(key)}
              />
            }
          />
        )}
      />
      <Drawers>
        {target !== undefined && (target !== null || resource.data !== null || resource.error !== null) && (
          <KeyEditor
            key={target?.id ?? "create"}
            value={target ?? undefined}
            live={target ? (all.find(({ id }) => id === target.id) ?? target) : undefined}
            readKey={target ? () => readKeyValue(target.id) : undefined}
            onUsage={(apiKey) => target && setUsage({ name: target.name, title: "调用方法", apiKey, saved: target })}
            defaultName={resource.data?.length === 0 ? t("默认密钥") : undefined}
            groups={groups.filter(Boolean)}
            tags={tags}
            onClose={close}
            onKeySaved={setUsage}
          />
        )}
        {metadata && (
          <KeyMetadata
            keys={metadata.keys}
            groups={groups.filter(Boolean)}
            tags={tags}
            drop={metadata.drop}
            onClose={() => setMetadata(null)}
            onLeft={(left) => setMetadata({ ...metadata, keys: left })}
          />
        )}
        {usage && <KeyUsage {...usage} onClose={() => setUsage(null)} />}
      </Drawers>
    </div>
  );
}
