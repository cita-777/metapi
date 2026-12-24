import { useEffect, useRef, useState } from "react";
import { Input } from "@/components/ui/controls";
import { Textarea } from "@/components/ui/primitives";
import { Button } from "@/components/ui/button";
import {
  Choice,
  Editor,
  Field,
  Toggle,
} from "@/components/shared/ManagementUi";
import { useDomainResource } from "@/app/domainResources";
import { ModelScope } from "./ModelScope";
import { ResourceFeedback } from "./ResourceFeedback";
import {
  api,
  commandResult,
  modelNames,
  savedResourceId,
  useResourceAction,
  type ManagementSite,
} from "./resourceQueries";
import {
  checkinDetectionLabels,
  type CheckinDetection,
} from "../../../../../shared/checkinDetection.js";
import {
  getSiteInitializationPreset,
  listSiteInitializationPresets,
} from "../../../../../shared/siteInitializationPresets.js";

const platforms = [
  "new-api",
  "one-api",
  "one-hub",
  "done-hub",
  "veloera",
  "anyrouter",
  "sub2api",
  "openai",
  "codex",
  "claude",
  "gemini",
  "cliproxyapi",
  "orcarouter",
  "cheaperinference",
  "nodecode",
  "hopscotch",
];

export function SiteEditor({
  value,
  onClose,
}: {
  value?: ManagementSite;
  onClose: () => void;
}) {
  const [draft, setDraft] = useState({
    name: value?.name ?? "",
    url: value?.url ?? "",
    platform: value?.platform ?? "",
    status: value?.status ?? "active",
    globalWeight: value?.globalWeight ?? 1,
    isPinned: value?.isPinned ?? false,
    sortOrder: value?.sortOrder ?? 0,
    maxConcurrency: value?.maxConcurrency ?? 0,
    useSystemProxy: value?.useSystemProxy ?? false,
    externalCheckinUrl: value?.externalCheckinUrl ?? "",
    checkinPreset: value?.checkinPreset ?? "auto",
    initializationPresetId: "",
    customHeadersOverrideRequestHeaders:
      value?.customHeadersOverrideRequestHeaders ?? false,
    postRefreshProbeEnabled: value?.postRefreshProbeEnabled ?? false,
    postRefreshProbeModel: value?.postRefreshProbeModel ?? "",
    postRefreshProbeScope: value?.postRefreshProbeScope ?? "single",
    postRefreshProbeLatencyThresholdMs:
      value?.postRefreshProbeLatencyThresholdMs ?? 0,
    apiEndpoints:
      value?.apiEndpoints.map(({ url, enabled, sortOrder }) => ({
        url,
        enabled,
        sortOrder,
      })) ?? [],
  });
  const [proxyUrl, setProxyUrl] = useState("");
  const [customHeaders, setCustomHeaders] = useState("");
  const [checkinDetection, setCheckinDetection] =
    useState<CheckinDetection | null>(value?.checkinDetection ?? null);
  const [models, setModels] = useState<string[]>([]);
  const [modelsEdited, setModelsEdited] = useState(false);
  const [saved, setSaved] = useState<{
    id: number;
    signature: string;
    status: string;
  } | null>(null);
  const detectionTarget = useRef(draft.url);
  detectionTarget.current = draft.url;
  const action = useResourceAction();
  const detect = useResourceAction();
  const detectCheckin = useResourceAction();
  const presets = useDomainResource(["sites"], (signal) =>
    api.getSiteCheckinPresets(signal),
  );
  const matchingPresets =
    presets.data?.filter((preset) => preset.platform === draft.platform) ?? [];
  const details = useDomainResource(
    ["sites", "models"],
    async (signal) => {
      if (!value) return { disabled: [], available: [] };
      const [disabled, available] = await Promise.all([
        api.getSiteDisabledModels(value.id, { signal }),
        api.getSiteAvailableModels(value.id, { signal }),
      ]);
      return {
        disabled: modelNames(disabled),
        available: modelNames(available),
      };
    },
    { resourceKey: value?.id ?? "new", enabled: Boolean(value) },
  );
  useEffect(() => {
    if (details.data && !modelsEdited) setModels(details.data.disabled);
  }, [details.data, modelsEdited]);
  const patch = (change: Partial<typeof draft>) =>
    setDraft((previous) => ({ ...previous, ...change }));
  const save = () =>
    action
      .run(
        async (options) => {
          const signature = JSON.stringify({ draft, proxyUrl, customHeaders });
          const existingId = saved?.id ?? value?.id;
          const unchanged = saved?.signature === signature;
          const payload = {
            ...draft,
            initializationPresetId: draft.initializationPresetId || undefined,
            ...((saved || value) &&
            draft.status === (saved?.status ?? value?.status)
              ? { status: undefined }
              : {}),
            ...(proxyUrl
              ? { proxyUrl: proxyUrl === "clear" ? null : proxyUrl }
              : {}),
            ...(customHeaders
              ? { customHeaders: JSON.parse(customHeaders) as unknown }
              : {}),
          };
          const id =
            unchanged && saved
              ? saved.id
              : savedResourceId(
                  existingId
                    ? await api.updateManagementSite(
                        existingId,
                        payload,
                        options,
                      )
                    : await api.addManagementSite(payload, options),
                );
          setSaved({ id, signature, status: draft.status });
          commandResult(
            await api.updateSiteDisabledModels(id, models, options),
          );
          return { success: true, id };
        },
        ["sites", "accounts", "models", "routes"],
      )
      .then((result) => {
        if (result) onClose();
      });

  return (
    <Editor
      title={value ? "编辑站点" : "添加站点"}
      onClose={onClose}
      onSave={() => {
        void save();
      }}
      saving={action.busy || details.loading || Boolean(details.error)}
      error={action.error}
    >
      <ResourceFeedback
        loading={details.loading}
        error={details.error}
        retry={() => {
          void details.reload();
        }}
      />
      {saved && action.error && (
        <p role="status" className="text-sm">
          站点 #{saved.id} 已保存，禁用模型尚未保存。再次保存将继续未完成步骤。
        </p>
      )}
      <Field label="站点名称">
        <Input
          required
          value={draft.name}
          onChange={(event) => patch({ name: event.target.value })}
        />
      </Field>
      <Field label="站点地址">
        <Input
          required
          type="url"
          value={draft.url}
          onChange={(event) => {
            patch({ url: event.target.value });
          }}
        />
      </Field>
      {!value && (
        <Choice
          label="站点初始化预设"
          value={draft.initializationPresetId}
          options={[
            { value: "", label: "自定义站点" },
            ...listSiteInitializationPresets().map((preset) => ({
              value: preset.id,
              label: preset.label,
            })),
          ]}
          onChange={(initializationPresetId) => {
            const preset = getSiteInitializationPreset(initializationPresetId);
            patch({
              initializationPresetId,
              ...(preset
                ? {
                    platform: preset.platform,
                    url: preset.defaultUrl ?? draft.url,
                    name: draft.name || preset.providerLabel,
                  }
                : {}),
            });
          }}
        />
      )}
      <Button
        type="button"
        variant="secondary"
        disabled={detect.busy || !draft.url}
        onClick={() => {
          const target = draft.url;
          void detect.run(
            async (options) => {
              const result = commandResult(
                await api.detectSite(target, options),
              );
              if (
                detectionTarget.current === target &&
                typeof result.platform === "string"
              )
                patch({ platform: result.platform });
              return result;
            },
            [],
            "已完成平台检测",
          );
        }}
      >
        {detect.busy ? "检测中…" : "检测平台"}
      </Button>
      <ResourceFeedback error={detect.error} notice={detect.notice} />
      <Field label="平台类型">
        <Choice
          label="平台类型"
          value={draft.platform}
          onChange={(platform) => {
            patch({
              platform,
              initializationPresetId: "",
              checkinPreset: "auto",
            });
            setCheckinDetection(null);
          }}
          options={[
            { value: "", label: "自动检测" },
            ...[...new Set([...platforms, draft.platform].filter(Boolean))].map(
              (platform) => ({ value: platform, label: platform }),
            ),
          ]}
        />
      </Field>
      <div className="grid grid-cols-2 gap-4">
        <Field label="站点权重">
          <Input
            required
            type="number"
            min={0.01}
            max={100}
            step="0.01"
            value={draft.globalWeight}
            onChange={(event) =>
              patch({ globalWeight: Number(event.target.value) })
            }
          />
        </Field>
        <Field label="最大并发" hint="0 表示不限制">
          <Input
            required
            type="number"
            min={0}
            max={100000}
            value={draft.maxConcurrency}
            onChange={(event) =>
              patch({ maxConcurrency: Number(event.target.value) })
            }
          />
        </Field>
      </div>
      <Toggle
        label="启用站点"
        hint="改变站点启停状态会同步改变关联账号状态。"
        checked={draft.status === "active"}
        onChange={(enabled) =>
          patch({ status: enabled ? "active" : "disabled" })
        }
      />
      <Toggle
        label="置顶站点"
        checked={draft.isPinned}
        onChange={(isPinned) => patch({ isPinned })}
      />
      <Field label="显示顺序" hint="数值越小越靠前。">
        <Input
          type="number"
          min={0}
          value={draft.sortOrder}
          onChange={(event) => patch({ sortOrder: Number(event.target.value) })}
        />
      </Field>
      <Toggle
        label="使用系统代理"
        checked={draft.useSystemProxy}
        onChange={(useSystemProxy) => patch({ useSystemProxy })}
      />
      <Field
        label="代理地址"
        hint={
          value?.hasProxy
            ? "已配置代理；留空保留，填写 clear 清除。"
            : "可选；留空继承系统设置。"
        }
      >
        <Input
          type="text"
          autoComplete="off"
          value={proxyUrl}
          onChange={(event) => setProxyUrl(event.target.value)}
        />
      </Field>
      <Field
        label="自定义请求头（JSON）"
        hint={
          value?.hasCustomHeaders
            ? "已配置；留空保留，填写 {} 清除。"
            : '可选；例如 {"X-Client":"metapi"}。'
        }
      >
        <Textarea
          value={customHeaders}
          onChange={(event) => setCustomHeaders(event.target.value)}
        />
      </Field>
      <Toggle
        label="覆盖同名请求头"
        hint="启用后，站点自定义请求头优先于转发请求中的同名字段。"
        checked={draft.customHeadersOverrideRequestHeaders}
        onChange={(customHeadersOverrideRequestHeaders) =>
          patch({ customHeadersOverrideRequestHeaders })
        }
      />
      <Field label="签到地址（可选）">
        <Input
          value={draft.externalCheckinUrl}
          onChange={(event) =>
            patch({ externalCheckinUrl: event.target.value })
          }
        />
      </Field>
      <Choice
        label="签到预设"
        value={draft.checkinPreset}
        options={[
          { value: "auto", label: "自动检测" },
          { value: "none", label: "不签到" },
          ...matchingPresets.map((preset) => ({
            value: preset.id,
            label: `${preset.label} · ${preset.automationMode}`,
          })),
          ...(!["auto", "none"].includes(draft.checkinPreset) &&
          !matchingPresets.some((preset) => preset.id === draft.checkinPreset)
            ? [{ value: draft.checkinPreset, label: draft.checkinPreset }]
            : []),
        ]}
        onChange={(checkinPreset) => patch({ checkinPreset })}
      />
      <ResourceFeedback
        loading={presets.loading}
        error={presets.error ?? detectCheckin.error}
        retry={() => void presets.reload()}
      />
      {value && (
        <div className="space-y-2 text-xs">
          {checkinDetection && (
            <p role="status">
              {checkinDetectionLabels[checkinDetection.state]} ·{" "}
              {checkinDetection.detectedAt}
              {checkinDetection.state === "matched" &&
                ` · ${checkinDetection.presetId}`}
              {checkinDetection.state === "ambiguous" &&
                ` · ${checkinDetection.candidates.join(", ")}`}
            </p>
          )}
          <Button
            type="button"
            size="sm"
            variant="secondary"
            disabled={
              detectCheckin.busy ||
              draft.url !== value.url ||
              draft.platform !== value.platform ||
              value.status !== "active"
            }
            onClick={() => {
              void detectCheckin
                .run(
                  (options) => api.detectSiteCheckin(value.id, options),
                  ["sites"],
                )
                .then((result) => {
                  if (result) setCheckinDetection(result);
                });
            }}
          >
            重新检测签到
          </Button>
        </div>
      )}
      <Field
        label="备用端点"
        hint="每行一个 HTTP(S) 地址。已有端点开关和顺序会保留。"
      >
        <Textarea
          value={draft.apiEndpoints.map((endpoint) => endpoint.url).join("\n")}
          onChange={(event) =>
            patch({
              apiEndpoints: event.target.value
                .split("\n")
                .map((url) => url.trim())
                .filter(Boolean)
                .map((url, index) => ({
                  url,
                  enabled:
                    draft.apiEndpoints.find((endpoint) => endpoint.url === url)
                      ?.enabled ?? true,
                  sortOrder: index,
                })),
            })
          }
        />
      </Field>
      {draft.apiEndpoints.map((endpoint, index) => (
        <Toggle
          key={`${index}:${endpoint.url}`}
          label={endpoint.url}
          checked={endpoint.enabled}
          onChange={(enabled) =>
            patch({
              apiEndpoints: draft.apiEndpoints.map((item, position) =>
                position === index ? { ...item, enabled } : item,
              ),
            })
          }
        />
      ))}
      <Toggle
        label="余额刷新后自动测速"
        checked={draft.postRefreshProbeEnabled}
        onChange={(postRefreshProbeEnabled) =>
          patch({ postRefreshProbeEnabled })
        }
      />
      {draft.postRefreshProbeEnabled && (
        <>
          <Field label="测速模型">
            <Input
              value={draft.postRefreshProbeModel}
              onChange={(event) =>
                patch({ postRefreshProbeModel: event.target.value })
              }
            />
          </Field>
          <Choice
            label="测速范围"
            value={draft.postRefreshProbeScope}
            options={[
              { value: "single", label: "单个模型" },
              { value: "all", label: "全部模型" },
            ]}
            onChange={(scope) =>
              patch({
                postRefreshProbeScope: scope === "all" ? "all" : "single",
              })
            }
          />
          <Field label="延迟阈值（ms）">
            <Input
              type="number"
              min={0}
              value={draft.postRefreshProbeLatencyThresholdMs}
              onChange={(event) =>
                patch({
                  postRefreshProbeLatencyThresholdMs: Number(
                    event.target.value,
                  ),
                })
              }
            />
          </Field>
        </>
      )}
      <ModelScope
        label="禁用模型"
        values={models}
        available={details.data?.available}
        onChange={(next) => {
          setModelsEdited(true);
          setModels(next);
        }}
        empty="未禁用任何模型"
      />
    </Editor>
  );
}
