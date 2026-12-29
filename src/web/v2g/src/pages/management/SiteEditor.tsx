import { usesManagementKey } from "../../../../domain/modelKey";
import { useRef, useState } from "react";
import { ExternalLink, RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/controls";
import { Textarea } from "@/components/ui/primitives";
import { BrandAvatar } from "@/components/shared/BrandAvatar";
import {
  Choice,
  Editor,
  Facts,
  Field,
  FieldAction,
  FormSection,
  ShortInput,
  Toggle,
} from "@/components/shared/ManagementUi";
import { useDomainResource } from "@/app/domainResources";
import { formatRelativeTime, formatUsd } from "../../../../domain/displayFormat";
import { useI18n } from "@/i18n";
import { Streak } from "../proxy-logs/Streak";
import { isRecord } from "../../../../valueHelpers";
import { DisabledModels } from "./DisabledModels";
import { ResourceFeedback } from "./ResourceFeedback";
import {
  api,
  commandResult,
  modelNames,
  savedResourceId,
  saveSiteDisabledModels,
  useResourceAction,
  type ManagementSite,
} from "./resourceQueries";
import {
  SITE_PLATFORMS,
  completeSiteUrl,
  duplicateSiteId,
  explainSiteError,
  isDuplicateSite,
  isUndetectedPlatform,
  isValidSiteUrl,
  officialBrand,
  platformLabel,
  siteNameFromUrl,
} from "./siteSetup";
import { ordinarySiteName, sitePlatformFields } from "../../../../domain/siteConnection";
import { analyzePrimarySiteUrl } from "../../../../../shared/sitePrimaryUrl.js";
import {
  checkinDetectionLabels,
  type CheckinDetection,
} from "../../../../../shared/checkinDetection.js";
import {
  getSiteInitializationPreset,
  listSiteInitializationPresets,
} from "../../../../../shared/siteInitializationPresets.js";

const CHECKIN_MODES: Record<string, string> = {
  automatic: "自动签到",
  recognize_only: "仅识别",
  conditional: "条件自动签到",
};

function parseHeaders(text: string): Record<string, string> {
  let headers: unknown;
  try {
    headers = JSON.parse(text);
  } catch {
    throw new Error("自定义请求头不是有效的 JSON");
  }
  if (!isRecord(headers)) throw new Error("自定义请求头必须是 JSON 对象");
  if (Object.values(headers).some(value => typeof value !== 'string')) throw new Error('自定义请求头的值必须是字符串');
  return headers as Record<string, string>;
}

/** 放在折叠分组里，展开后才读取预设。 */
function CheckinFields({
  site,
  platform,
  urlChanged,
  preset,
  onPresetChange,
}: {
  site?: ManagementSite;
  platform: string;
  urlChanged: boolean;
  preset: string;
  onPresetChange: (preset: string) => void;
}) {
  const presets = useDomainResource(["sites"], (signal) =>
    api.listCheckinPresets(signal),
  );
  const { language } = useI18n();
  const detect = useResourceAction();
  const [detection, setDetection] = useState<CheckinDetection | null>(
    site?.checkinDetection ?? null,
  );
  const presetName = (id: string) =>
    presets.data?.find((entry) => entry.id === id)?.label ?? id;
  const matching =
    presets.data?.filter((entry) => entry.platform === platform) ?? [];
  const found = detection && platform === site?.platform && (
    <span role="status">
      {checkinDetectionLabels[detection.state]}
      {detection.state === "matched" && `：${presetName(detection.presetId)}`}
      {detection.state === "ambiguous" &&
        `：${detection.candidates.map(presetName).join("、")}`}
      <span translate="no" className="ml-3">
        {formatRelativeTime(detection.detectedAt, language)}
      </span>
    </span>
  );
  return (
    <>
      <Field
        label="签到方式"
        hint={found || undefined}
        action={
          site && (
            <FieldAction
              disabled={
                detect.busy ||
                urlChanged ||
                platform !== site.platform ||
                site.status !== "active"
              }
              onClick={() => {
                void detect
                  .run(
                    (options) => api.detectSiteCheckin(site.id, options),
                    ["sites"],
                    "签到方式检测已完成",
                  )
                  .then((result) => {
                    if (result) setDetection(result);
                  });
              }}
            >
              {detect.busy ? "检测中…" : "重新检测"}
            </FieldAction>
          )
        }
      >
        <Choice
          label="签到方式"
          value={preset}
          options={[
            { value: "auto", label: "自动检测" },
            { value: "none", label: "不签到" },
            ...matching.map((entry) => ({
              value: entry.id,
              label: `${entry.label}（${CHECKIN_MODES[entry.automationMode] ?? entry.automationMode}）`,
            })),
            ...(!["auto", "none"].includes(preset) &&
            !matching.some((entry) => entry.id === preset)
              ? [{ value: preset, label: preset }]
              : []),
          ]}
          onChange={onPresetChange}
        />
      </Field>
      <ResourceFeedback
        loading={presets.loading}
        error={presets.error ?? detect.error}
        retry={() => void presets.reload()}
      />
    </>
  );
}

/** 站点名称下面的几项事实。 */
function SiteFacts({ site }: { site: ManagementSite }) {
  const connections = site.accountCount - (site.oauthAccountCount ?? 0);
  return (
    <Facts>
      {site.status !== "active" && <span className="font-semibold">已停用</span>}
      <span>{connections > 0 ? `${connections} 个连接` : "还没有连接"}</span>
      {site.totalBalanceUsd != null && <span>{`余额 ${formatUsd(site.totalBalanceUsd)}`}</span>}
    </Facts>
  );
}

export function SiteEditor({
  value,
  existingSites = [],
  onClose,
  onCreated,
}: {
  value?: ManagementSite;
  /** 重复添加站点时，服务端未返回 ID 时的回退查找。 */
  existingSites?: readonly ManagementSite[];
  onClose: () => void;
  /** 新站点保存完成后，页面接着打开添加连接。 */
  onCreated?: (site: { id: number; name: string }) => void;
}) {
  const [draft, setDraft] = useState({
    name: value ? ordinarySiteName(value) : "",
    url: value?.url ?? "",
    urlAutoFilled: false,
    platform: value?.platform ?? "",
    globalWeight: String(value?.globalWeight ?? 1),
    isPinned: value?.isPinned ?? false,
    sortOrder: String(value?.sortOrder ?? 0),
    // 0 表示不限，和留空一样显示。
    maxConcurrency: value?.maxConcurrency ? String(value.maxConcurrency) : "",
    useSystemProxy: value?.useSystemProxy ?? false,
    externalCheckinUrl: value?.externalCheckinUrl ?? "",
    checkinPreset: value?.checkinPreset ?? "auto",
    initializationPresetId: "",
    customHeadersOverrideRequestHeaders:
      value?.customHeadersOverrideRequestHeaders ?? false,
    preserveOriginalContent: value?.preserveOriginalContent ?? false,
    postRefreshProbeEnabled: value?.postRefreshProbeEnabled ?? false,
    postRefreshProbeModel: value?.postRefreshProbeModel ?? "",
    postRefreshProbeScope: value?.postRefreshProbeScope ?? "single",
    postRefreshProbeLatencyThresholdMs:
      value?.postRefreshProbeLatencyThresholdMs
        ? String(value.postRefreshProbeLatencyThresholdMs)
        : "",
    apiEndpoints:
      value?.apiEndpoints.map(({ url, enabled, sortOrder }) => ({
        url,
        enabled,
        sortOrder,
      })) ?? [],
  });
  const [network, setNetwork] = useState({
    proxyUrl: "",
    clearProxy: false,
    headers: "",
    clearHeaders: false,
  });
  // 没有改动时为 null，保存时不提交，避免用未读取到的列表覆盖服务器上的设置。
  const [models, setModels] = useState<string[] | null>(null);
  const siteId = value?.id;
  /** 收起时也要写出禁用了哪些模型。 */
  const disabledModels = useDomainResource(
    ["sites", "models"],
    async (signal) =>
      siteId === undefined ? [] : modelNames(await api.sites.disabledModels(siteId, { signal })),
    { enabled: siteId !== undefined, resourceKey: siteId },
  );
  const [saved, setSaved] = useState<{
    id: number;
    signature: string;
    externalCheckinUrl: string | null;
  } | null>(null);
  // 新建时平台放在高级设置里自动识别，识别不出来才移到站点地址下面。
  const [undetected, setUndetected] = useState(false);
  const detectionTarget = useRef(draft.url);
  detectionTarget.current = draft.url;
  const action = useResourceAction();
  const detect = useResourceAction();
  const defaultName = siteNameFromUrl(draft.url);
  const managed = usesManagementKey(draft.platform);
  const showCheckinUrl = !managed || !!value?.externalCheckinUrl;
  const patch = (change: Partial<typeof draft>) =>
    setDraft((previous) => ({ ...previous, ...change }));
  const patchNetwork = (change: Partial<typeof network>) =>
    setNetwork((previous) => ({ ...previous, ...change }));
  const choosePreset = (initializationPresetId: string) => {
    const preset = getSiteInitializationPreset(initializationPresetId);
    const previous = getSiteInitializationPreset(draft.initializationPresetId);
    action.clearError();
    patch({
      initializationPresetId,
      ...sitePlatformFields(draft, preset?.platform ?? "", !value, preset?.defaultUrl),
      ...(draft.name === "" || draft.name === previous?.providerLabel
        ? { name: preset?.providerLabel ?? "" }
        : {}),
    });
  };
  const save = async (options: Parameters<typeof saveSiteDisabledModels>[2]) => {
    const signature = JSON.stringify({ draft, network });
    const existingId = saved?.id ?? value?.id;
    const url = completeSiteUrl(draft.url);
    if (!url) throw new Error("请填写站点地址");
    if (!isValidSiteUrl(url)) throw new Error("地址不正确");
    const name = draft.name.trim() || defaultName;
    if (!name) throw new Error("请填写站点名称");
    const { urlAutoFilled: _, externalCheckinUrl, initializationPresetId, platform, ...fields } = draft;
    // 未回显的旧链接也会读成 null。只在用户修改或清空时提交，避免改名时覆盖原配置。
    const checkinUrl = externalCheckinUrl.trim() || null;
    const previousCheckinUrl = saved ? saved.externalCheckinUrl : value?.externalCheckinUrl;
    const payload = {
      ...fields,
      ...(showCheckinUrl && checkinUrl !== previousCheckinUrl ? { externalCheckinUrl: checkinUrl } : {}),
      platform: platform || undefined,
      url,
      name: value && name === ordinarySiteName(value) ? value.name : name,
      globalWeight: Number(draft.globalWeight || 1),
      sortOrder: Number(draft.sortOrder || 0),
      maxConcurrency: Number(draft.maxConcurrency || 0),
      postRefreshProbeLatencyThresholdMs: Number(
        draft.postRefreshProbeLatencyThresholdMs || 0,
      ),
      ...(network.clearProxy
        ? { proxyUrl: null }
        : network.proxyUrl.trim()
          ? { proxyUrl: network.proxyUrl.trim() }
          : {}),
      ...(network.clearHeaders
        ? { customHeaders: {} }
        : network.headers.trim()
          ? { customHeaders: parseHeaders(network.headers) }
          : {}),
    };
    let id = saved?.signature === signature ? saved.id : null;
    if (id === null) {
      try {
        const response = existingId
          ? await api.patchSite(existingId, { ...payload, scope: 'ordinary' }, options)
          : await api.createSite({ ...payload, initializationPresetId: initializationPresetId || undefined }, options);
        id = savedResourceId(response);
      } catch (error: unknown) {
        if (!existingId && isDuplicateSite(error)) {
          const fromServer = duplicateSiteId(error);
          const normalized = analyzePrimarySiteUrl(url).persistedUrl;
          const matched = fromServer
            ? existingSites.find((site) => site.id === fromServer) ?? { id: fromServer, name }
            : existingSites.find(
                (site) =>
                  analyzePrimarySiteUrl(site.url).persistedUrl === normalized &&
                  (!draft.platform || site.platform === draft.platform),
              );
          if (matched) return { success: true, id: matched.id, name: matched.name, existing: true };
        }
        if (isUndetectedPlatform(error)) setUndetected(true);
        return explainSiteError(error);
      }
    }
    setSaved({ id, signature, externalCheckinUrl: checkinUrl });
    if (models) {
      // 新站点还没有连接，没有路由要重新生成。
      if (value) await saveSiteDisabledModels(id, models, options, "ordinary");
      else commandResult(await api.sites.replaceDisabledModels(id, models, options, "ordinary"));
    }
    return { success: true, id, name, existing: false };
  };

  const recognize = () => {
    const target = draft.url;
    void detect.run(
      async (options) => {
        if (!isValidSiteUrl(target)) throw new Error("地址不正确");
        const result = commandResult(
          await api
            .detectSite(completeSiteUrl(target), options)
            .catch(explainSiteError),
        );
        if (
          detectionTarget.current === target &&
          typeof result.platform === "string"
        )
          patch({ platform: result.platform });
        return result;
      },
      [],
      (result) => `识别为 ${platformLabel(String(result.platform ?? ""))}`,
    );
  };
  const platformField = (
    <Field inline group label="平台类型">
      {value && (
        <Button
          type="button"
          variant="ghost"
          size="icon-xs"
          title={detect.busy ? "正在识别…" : "按地址重新识别"}
          aria-label="按地址重新识别平台"
          disabled={detect.busy || !draft.url.trim()}
          onClick={recognize}
          className="mt-0.5 mr-1 text-muted-foreground"
        >
          <RefreshCw className={detect.busy ? "animate-spin" : undefined} />
        </Button>
      )}
      <Choice
        short
        searchable
        label="平台类型"
        value={draft.platform}
        onChange={(platform) =>
          patch({
            ...sitePlatformFields(draft, platform, !value),
            initializationPresetId: "",
            checkinPreset: "auto",
          })
        }
        options={[
          { value: "", label: "自动识别" },
          ...[
            ...new Set([...SITE_PLATFORMS, draft.platform].filter(Boolean)),
          ].map((platform) => ({
            value: platform,
            label: platformLabel(platform),
          })),
        ]}
      />
    </Field>
  );
  const brand = value && officialBrand(value.url);
  const settings = (
    <>
      <FormSection
        title="调度和排序"
        plain="权重 1，不限并发"
        summary={[
          Number(draft.globalWeight || 1) !== 1 && `权重 ${Number(draft.globalWeight)}`,
          Number(draft.maxConcurrency || 0) > 0 && `并发 ${Number(draft.maxConcurrency)}`,
          draft.apiEndpoints.length > 0 && `${draft.apiEndpoints.length} 个备用地址`,
          draft.isPinned && "已置顶",
        ]}
      >
        <Field inline label="站点权重" hint="越大分到的请求越多">
          <ShortInput
            type="number"
            min={0.01}
            max={100}
            step="0.01"
            placeholder="1"
            value={draft.globalWeight}
            onChange={(event) => patch({ globalWeight: event.target.value })}
          />
        </Field>
        <Field inline label="最大并发">
          <ShortInput
            type="number"
            min={0}
            max={100000}
            placeholder="不限"
            value={draft.maxConcurrency}
            onChange={(event) => patch({ maxConcurrency: event.target.value })}
          />
        </Field>
        <Field label="备用地址">
          <Textarea
            placeholder="每行一个，主地址不可用时使用"
            value={draft.apiEndpoints
              .map((endpoint) => endpoint.url)
              .join("\n")}
            onChange={(event) =>
              patch({
                apiEndpoints: event.target.value
                  .split("\n")
                  .map((url) => url.trim())
                  .filter(Boolean)
                  .map((url, index) => ({
                    url,
                    enabled:
                      draft.apiEndpoints.find(
                        (endpoint) => endpoint.url === url,
                      )?.enabled ?? true,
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
          label="置顶站点"
          checked={draft.isPinned}
          onChange={(isPinned) => patch({ isPinned })}
        />
        <Field inline label="显示顺序" hint="数值越小越靠前">
          <ShortInput
            type="number"
            min={0}
            placeholder="0"
            value={draft.sortOrder}
            onChange={(event) => patch({ sortOrder: event.target.value })}
          />
        </Field>
      </FormSection>
      <FormSection
        title="代理和请求头"
        plain="没有设置"
        summary={[
          draft.preserveOriginalContent && "保留原始内容",
          draft.useSystemProxy && "系统代理",
          (network.proxyUrl.trim() || (value?.hasProxy && !network.clearProxy)) && "单独的代理",
          (network.headers.trim() || (value?.hasCustomHeaders && !network.clearHeaders)) && "自定义请求头",
        ]}
      >
        <Toggle
          label="同协议时保留原始内容"
          hint="仅适用于普通 API Key。请求和响应分别判断是否原样转发。原样响应保留上游模型名，不补结束标记。原样请求不补用量参数，费用可能缺失"
          checked={draft.preserveOriginalContent}
          onChange={(preserveOriginalContent) => patch({ preserveOriginalContent })}
        />
        <Toggle
          label="使用系统代理"
          checked={draft.useSystemProxy}
          onChange={(useSystemProxy) => patch({ useSystemProxy })}
        />
        <Field label="站点代理地址">
          <Input
            autoComplete="off"
            placeholder={
              value?.hasProxy
                ? "已配置，留空则不修改"
                : "http://127.0.0.1:7890"
            }
            disabled={network.clearProxy}
            value={network.proxyUrl}
            onChange={(event) => patchNetwork({ proxyUrl: event.target.value })}
          />
        </Field>
        {value?.hasProxy && (
          <Toggle
            label="清除已配置的代理"
            checked={network.clearProxy}
            onChange={(clearProxy) => patchNetwork({ clearProxy })}
          />
        )}
        <Field label="自定义请求头（JSON）">
          <Textarea
            className="font-mono"
            spellCheck={false}
            placeholder={
              value?.hasCustomHeaders
                ? "已配置，留空则不修改"
                : '{"X-Client": "metapi"}'
            }
            disabled={network.clearHeaders}
            value={network.headers}
            onChange={(event) => patchNetwork({ headers: event.target.value })}
          />
        </Field>
        {value?.hasCustomHeaders && (
          <Toggle
            label="清除已配置的请求头"
            checked={network.clearHeaders}
            onChange={(clearHeaders) => patchNetwork({ clearHeaders })}
          />
        )}
        <Toggle
          label="覆盖同名请求头"
          checked={draft.customHeadersOverrideRequestHeaders}
          onChange={(customHeadersOverrideRequestHeaders) =>
            patch({ customHeadersOverrideRequestHeaders })
          }
        />
      </FormSection>
      {showCheckinUrl && (
        <FormSection
          title="签到"
          defaultOpen={managed}
          plain={managed ? "没有设置" : "自动检测"}
          summary={[
            !managed && draft.checkinPreset !== "auto" && (draft.checkinPreset === "none" ? "不签到" : "指定了方式"),
            draft.externalCheckinUrl.trim() && "手动签到地址",
          ]}
        >
          {!managed && (
            <CheckinFields
              site={value}
              platform={draft.platform}
              urlChanged={draft.url !== value?.url}
              preset={draft.checkinPreset}
              onPresetChange={(checkinPreset) => patch({ checkinPreset })}
            />
          )}
          <Field label="手动签到地址">
            <Input
              placeholder={managed ? undefined : "留空则使用站点地址"}
              value={draft.externalCheckinUrl}
              onChange={(event) =>
                patch({ externalCheckinUrl: event.target.value })
              }
            />
          </Field>
        </FormSection>
      )}
      <FormSection
        title="自动测速"
        plain="未开启"
        summary={
          draft.postRefreshProbeEnabled
            ? [
                draft.postRefreshProbeScope === "all"
                  ? "全部模型"
                  : draft.postRefreshProbeModel.trim()
                    ? <span translate="no">{draft.postRefreshProbeModel.trim()}</span>
                    : "单个模型",
                Number(draft.postRefreshProbeLatencyThresholdMs || 0) > 0 &&
                  `最大延迟 ${Number(draft.postRefreshProbeLatencyThresholdMs)} ms`,
              ]
            : []
        }
      >
        <Toggle
          label="余额刷新后自动测速"
          hint="会产生少量用量"
          checked={draft.postRefreshProbeEnabled}
          onChange={(postRefreshProbeEnabled) =>
            patch({ postRefreshProbeEnabled })
          }
        />
        {draft.postRefreshProbeEnabled && (
          <>
            <Field group label="测速范围">
              <Choice
                tiles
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
            </Field>
            {draft.postRefreshProbeScope === "single" && (
              <Field label="测速模型">
                <Input
                  placeholder="自动选择"
                  value={draft.postRefreshProbeModel}
                  onChange={(event) =>
                    patch({ postRefreshProbeModel: event.target.value })
                  }
                />
              </Field>
            )}
            <Field inline label="最大延迟" hint="超过时按不可用处理">
              <ShortInput
                after="ms"
                type="number"
                min={0}
                placeholder="不限"
                value={draft.postRefreshProbeLatencyThresholdMs}
                onChange={(event) =>
                  patch({
                    postRefreshProbeLatencyThresholdMs: event.target.value,
                  })
                }
              />
            </Field>
          </>
        )}
      </FormSection>
      <FormSection
        title="禁用模型"
        plain={disabledModels.error ? undefined : "没有"}
        summary={(models ?? disabledModels.data ?? []).map((model) => <span key={model} translate="no">{model}</span>)}
      >
        <DisabledModels
          siteId={value?.id}
          values={models}
          onChange={setModels}
        />
      </FormSection>
    </>
  );

  return (
    <Editor
      title={value ? "编辑站点" : "添加站点"}
      name={
        value && {
          label: "站点名称",
          value: draft.name,
          onChange: (name) => patch({ name }),
          placeholder: defaultName,
          required: true,
        }
      }
      avatar={brand && <BrandAvatar model={brand} size={36} />}
      description={value && <SiteFacts site={value} />}
      onClose={onClose}
      saving={action.busy}
      saveLabel={value || saved ? undefined : "添加站点"}
      savingLabel={value || saved ? undefined : "正在添加…"}
      error={action.error}
      notice={
        saved && action.error
          ? "站点已保存，再次保存会继续保存禁用模型"
          : undefined
      }
      draft={{ draft, network, models }}
      onSave={() => {
        void action
          .run(
            save,
            ["sites", "accounts", "models", "routes"],
            // 添加后马上打开连接抽屉时不弹提示，避免盖住抽屉标题。
            (result) => (result.existing ? "" : value ? "站点已保存" : onCreated ? "" : "站点已添加"),
          )
          .then((result) => {
            if (!result) return;
            onClose();
            if (!value) onCreated?.({ id: result.id, name: result.name });
          });
      }}
    >
      {!value && (
        <Field
          label="常用服务"
          hint={getSiteInitializationPreset(draft.initializationPresetId)?.description}
        >
          <Choice
            label="常用服务"
            value={draft.initializationPresetId}
            options={[
              { value: "", label: "其他（中转站、公益站）" },
              ...listSiteInitializationPresets().map((preset) => ({
                value: preset.id,
                label: preset.label,
              })),
            ]}
            onChange={choosePreset}
          />
        </Field>
      )}
      {value && <Streak of={{ siteId: value.id }} />}
      <Field
        label="站点地址"
        action={
          value && isValidSiteUrl(draft.url) && (
            <FieldAction asChild>
              <a href={completeSiteUrl(draft.url)} target="_blank" rel="noopener noreferrer" title="在新窗口打开">
                打开
                <ExternalLink />
              </a>
            </FieldAction>
          )
        }
      >
        <Input
          required
          autoFocus={!value}
          inputMode="url"
          autoComplete="off"
          spellCheck={false}
          placeholder="https://api.example.com"
          value={draft.url}
          onChange={(event) => {
            action.clearError();
            detect.clearError();
            patch({ url: event.target.value, urlAutoFilled: false });
          }}
          onBlur={() => patch({ url: completeSiteUrl(draft.url) })}
        />
      </Field>
      {value && <ResourceFeedback error={detect.error} />}
      {(value || undetected) && platformField}
      {value ? (
        settings
      ) : (
        <>
          <Field label="站点名称">
            <Input
              placeholder={defaultName || "留空则使用域名"}
              value={draft.name}
              onChange={(event) => patch({ name: event.target.value })}
            />
          </Field>
          <FormSection title="高级设置" plain="平台、调度、代理、签到">
            {!undetected && platformField}
            {settings}
          </FormSection>
        </>
      )}
    </Editor>
  );
}
