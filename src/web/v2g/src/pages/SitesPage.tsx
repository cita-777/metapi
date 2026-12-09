import { useI18n } from '../../../i18n';
import { formatEntityCount } from '../../../domain/displayText';
import { useEffect, useRef, useState, lazy, Suspense } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Pencil, Download, RefreshCw, Activity } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/controls";
import {
  PageHeading,
  Stats,
  RecordList,
  StatusBadge,
  CreateButton,
  Choice,
  DeleteAction,
} from "@/components/shared/ManagementUi";
import {
  api,
  useSites,
  useResourceAction,
  type ManagementSite,
} from "./management/resourceQueries";
import { ResourceFeedback } from "./management/ResourceFeedback";
const SiteEditor = lazy(() =>
  import("./management/SiteEditor").then((module) => ({
    default: module.SiteEditor,
  })),
);

export default function SitesPage() {
  const { t } = useI18n();
  const resource = useSites();
  const action = useResourceAction();
  const [params] = useSearchParams();
  const [edit, setEdit] = useState<ManagementSite | null | undefined>(
    params.has("create") ? null : undefined,
  );
  const [status, setStatus] = useState("all");
  const sites = [...(resource.data ?? [])].sort(
    (left, right) =>
      Number(right.isPinned) - Number(left.isPinned) ||
      left.sortOrder - right.sortOrder ||
      left.id - right.id,
  );
  const rows = sites
    .filter((site) => status === "all" || site.status === status)
    .map((site) => ({ ...site, id: String(site.id), serverId: site.id }));
  const toggle = async (ids: number[], enabled: boolean, clear?: () => void) => {
    const result = await action.run(
      (options) =>
        api.batchUpdateSites(
          { ids, action: enabled ? "enable" : "disable" },
          options,
        ),
      ["sites", "accounts", "models", "routes"],
    );
    if (result?.failedItems.length === 0) clear?.();
  };
  const openedQuery = useRef("");
  useEffect(() => {
    const id = params.get("edit") ?? params.get("focusSiteId");
    if (!id || openedQuery.current === params.toString()) return;
    const selected = sites.find((row) => String(row.id) === id);
    if (!selected) return;
    openedQuery.current = params.toString();
    setEdit(selected);
  }, [params, sites]);
  return (
    <div className="space-y-5">
      <PageHeading
        title="站点管理"
        description="管理上游平台、代理和并发配置，关联连接与模型。"
        action={
          <>
            <Button
              size="sm"
              variant="secondary"
              disabled={resource.loading}
              onClick={() => {
                void resource.reload();
              }}
            >
              <RefreshCw />
              刷新
            </Button>
            <Button
              size="sm"
              variant="secondary"
              onClick={() => {
                const blob = new Blob([JSON.stringify(sites, null, 2)], {
                  type: "application/json",
                });
                const url = URL.createObjectURL(blob);
                const anchor = document.createElement("a");
                anchor.href = url;
                anchor.download = "metapi-sites.json";
                anchor.click();
                URL.revokeObjectURL(url);
              }}
            >
              <Download />
              导出站点
            </Button>
            <CreateButton onClick={() => setEdit(null)}>添加站点</CreateButton>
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
          { label: "全部站点", value: resource.data ? sites.length : "—" },
          {
            label: "已启用",
            value: resource.data
              ? sites.filter((site) => site.status === "active").length
              : "—",
          },
          {
            label: "关联连接",
            value: resource.data
              ? sites.reduce((count, site) => count + site.accountCount, 0)
              : "—",
          },
          {
            label: "使用系统代理",
            value: resource.data
              ? sites.filter((site) => site.useSystemProxy).length
              : "—",
          },
        ]}
      />
      <RecordList
        label="站点"
        rows={rows}
        initialQuery={params.get("q") ?? ""}
        searchText={(site) => `${site.name} ${site.url} ${site.platform}`}
        filters={
          <Choice
            label="站点状态"
            value={status}
            onChange={setStatus}
            options={[
              { value: "all", label: "全部状态" },
              { value: "active", label: "已启用" },
              { value: "disabled", label: "已停用" },
            ]}
          />
        }
        batch={(ids, clear) => (
          <>
            <Button
              size="xs"
              disabled={action.busy}
              onClick={() => {
                void toggle(ids.map(Number), true, clear);
              }}
            >
              启用
            </Button>
            <Button
              size="xs"
              variant="secondary"
              disabled={action.busy}
              onClick={() => {
                void toggle(ids.map(Number), false, clear);
              }}
            >
              停用
            </Button>
          </>
        )}
        columns={[
          {
            label: "站点",
            render: (site) => (
              <button
                type="button"
                onClick={() =>
                  setEdit(sites.find((item) => item.id === site.serverId))
                }
                className="max-w-64 cursor-pointer text-left group"
              >
                <span
                  translate="no"
                  className="block font-semibold text-[var(--cb-primary-ink)] group-hover:underline"
                >
                  {site.name}
                </span>
                <span title={site.url} translate="no" className="cb-faint mt-1 block truncate font-mono text-xs">
                  {site.url}
                </span>
              </button>
            ),
          },
          {
            label: "平台",
            render: (site) => <span className="text-xs">{site.platform}</span>,
          },
          {
            label: "连接",
            render: (site) => (
              <Link
                className="font-medium text-[var(--cb-primary-ink)] underline"
                to={`/accounts?siteId=${site.id}`}
              >
                {formatEntityCount(site.accountCount, 'connection', t)}
              </Link>
            ),
          },
          {
            label: "权重 / 并发",
            render: (site) => (
              <span className="tabular-nums">
                {site.globalWeight} / {site.maxConcurrency || "不限"}
              </span>
            ),
          },
          {
            label: "状态",
            render: (site) => (
              <StatusBadge status={site.status === "active" ? "ok" : "off"} />
            ),
          },
          {
            label: "操作",
            render: (site) => (
              <div className="flex items-center gap-2">
                <Switch
                  aria-label={`启用站点 ${site.name}`}
                  checked={site.status === "active"}
                  disabled={action.busy}
                  onCheckedChange={(enabled) => {
                    void toggle([site.serverId], enabled);
                  }}
                />
                <Button
                  variant="ghost"
                  size="icon-xs"
                  aria-label={`探测站点 ${site.name}`}
                  disabled={action.busy}
                  onClick={() => {
                    void action.run(
                      (options) =>
                        api.probeSiteNow(
                          site.serverId,
                          { scope: "single" },
                          options,
                        ),
                      ["sites", "accounts", "models", "routes"],
                      "站点探测已完成",
                    );
                  }}
                >
                  <Activity />
                </Button>
                <Button
                  variant="ghost"
                  size="icon-xs"
                  aria-label={`编辑站点 ${site.name}`}
                  onClick={() =>
                    setEdit(sites.find((item) => item.id === site.serverId))
                  }
                >
                  <Pencil />
                </Button>
                <DeleteAction
                  title={site.name}
                  description="将删除站点、关联连接与通道，历史日志保留。"
                  onConfirm={() => {
                    void action.run(
                      (options) => api.deleteSite(site.serverId, options),
                      ["sites", "accounts", "tokens", "models", "routes"],
                      "站点已删除",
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
          <SiteEditor
            value={edit ?? undefined}
            onClose={() => setEdit(undefined)}
          />
        </Suspense>
      )}
    </div>
  );
}
