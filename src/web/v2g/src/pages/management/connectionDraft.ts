import { usesManagementKey } from "../../../../domain/modelKey";
import { connectionModes, ordinarySiteName, requiresOAuth, type OrdinaryMode } from "../../../../domain/siteConnection";
import { buildBatchApiKeyConnectionName, parseBatchApiKeys } from "../../../../../shared/apiKeyBatch.js";
import { detectSiteInitializationPreset } from "../../../../../shared/siteInitializationPresets.js";
import { hasSiteTokens, type ManagementAccount, type ManagementSite } from "./resourceQueries";

export type SavedProgress = {
  id: number;
  signature: string;
  revision?: number;
  identity: string;
  credentialSignature: string;
  draftSignature?: string;
  authorizationSessionId?: string;
  proxy?: string;
  /** 连接已保存，但还没有读到模型。 */
  discoveryPending?: boolean;
  /** 设置已写入，等待站点确认新会话。 */
  pendingSession?: { settings: string; receipt: Record<string, unknown> };
  result?: Record<string, unknown>;
};

export function initialConnectionDraft(
  value: ManagementAccount | undefined, initialName: string, sourceMode: string,
  initialSiteId: string | undefined, initialProvider: string,
) {
  return {
    name: initialName,
    note: value?.note ?? "",
    isPinned: value?.isPinned ?? false,
    sortOrder: value?.sortOrder ?? 0,
    unitCost: value?.unitCost == null ? "" : String(value.unitCost),
    siteId: String(value?.siteId ?? initialSiteId ?? ""),
    mode: sourceMode,
    provider: sourceMode === "oauth" ? (value?.oauthProvider ?? initialProvider) : "",
    projectId: "",
    accessToken: "",
    autoCreateModelKey: true,
    limitUsd: "",
    platformUserId: value?.platformUserId ? String(value.platformUserId) : "",
    proxyUrl: "",
    clearProxy: false,
    // 没改过时沿用连接现在的设置。
    useSystemProxy: undefined as boolean | undefined,
    username: value?.username ?? "",
    password: "",
    refreshToken: "",
    tokenExpiresAt: "",
    // 留空时沿用站点预设的建议。
    skipModelFetch: undefined as boolean | undefined,
    // 编辑时保留 expired，直到用户操作开关；即使关掉再打开，重试时也要明确提交 active。
    status:
      !value || value.status === "active"
        ? "active"
        : value.status === "expired"
          ? "expired"
          : "disabled",
    checkin: value?.checkinEnabled ?? true,
  };
}

type Draft = ReturnType<typeof initialConnectionDraft>;

function connectionIdentity(draft: Draft, siteId: string, sourceMode: string, value: ManagementAccount | undefined, saved: SavedProgress | null) {
  const identity = JSON.stringify([
    Number(siteId),
    draft.mode === "password" ? "session" : draft.mode,
    draft.provider,
  ]);
  const currentAccountId = saved?.id ?? value?.id;
  const currentRevision = saved?.revision ?? value?.identityRevision;
  const identityChanged = Boolean(
    currentAccountId &&
    identity !==
      (saved?.identity ??
        JSON.stringify([
          value?.siteId,
          sourceMode,
          value?.oauthProvider ?? "",
        ])),
  );
  const enablesWithoutModels =
    value?.status === "disabled" &&
    value.modelCount === 0 &&
    draft.status === "active";
  return { identity, currentAccountId, currentRevision, identityChanged, enablesWithoutModels };
}

/** 渲染和提交用同一份站点选择、凭据模式、默认名称与代理设置。 */
export function resolveConnectionDraft(input: {
  draft: Draft;
  value?: ManagementAccount;
  saved: SavedProgress | null;
  sourceMode: string;
  initialName: string;
  siteRows?: readonly ManagementSite[] | null;
  editedModels: string[] | null;
}) {
  const { draft, value, saved, sourceMode, initialName, siteRows, editedModels } = input;
  const oauthMode = sourceMode === "oauth";
  const apiKeyMode = draft.mode === "apikey";
  const selectableSites = (siteRows ?? []).filter((site) => !requiresOAuth(site));
  const siteId = draft.siteId ||
    (!oauthMode && !value && selectableSites.length === 1 ? String(selectableSites[0].id) : "");
  const selectedSite = selectableSites.find((site) => String(site.id) === siteId);

  // 原有面板账号只能在原站点重新登录，换站点时需要提供新凭据。
  const availableModes = (site?: ManagementSite): readonly OrdinaryMode[] =>
    site ? connectionModes(site).filter((mode) =>
      mode !== "password" || !value || (hasSiteTokens(value) && value.siteId === site.id),
    ) : [];
  const modes = availableModes(selectedSite);
  const managed = usesManagementKey(selectedSite?.platform);
  // 仅新建且默认跳过模型列表的预设会预填模型。
  const detectedPreset =
    apiKeyMode && selectedSite
      ? detectSiteInitializationPreset(selectedSite.url, selectedSite.platform)
      : null;
  const preset =
    !value && detectedPreset?.recommendedSkipModelFetch ? detectedPreset : null;
  const skipModelFetch =
    apiKeyMode && !managed &&
    (draft.skipModelFetch ??
      Boolean(detectedPreset?.recommendedSkipModelFetch ||
        (value && detectedPreset?.skipModelValidationOnKeyChange)));
  const manualModels = editedModels ?? preset?.recommendedModels ?? [];
  const keys = apiKeyMode ? parseBatchApiKeys(draft.accessToken) : [];
  const accessToken = apiKeyMode ? keys[0] ?? "" : draft.accessToken.trim();
  const batch = !value && !saved && keys.length > 1;
  // 普通连接的编号不包含同址的订阅账号。
  const linked = selectedSite ? selectedSite.accountCount - (selectedSite.oauthAccountCount ?? 0) : 0;
  const defaultBaseName = !value && !saved && (apiKeyMode || managed) && selectedSite
    ? ordinarySiteName(selectedSite)
    : "";
  // 批量按本次输入顺序从 #1 开始，单条接着已有连接编号。
  const defaultName = batch ? defaultBaseName : buildBatchApiKeyConnectionName(defaultBaseName, linked, linked + 1);
  // 单独的代理优先于系统代理，改用系统代理时要一起清掉。
  const dropsProxy =
    draft.clearProxy || (oauthMode && draft.useSystemProxy === true);
  const proxyUrl = dropsProxy ? "" : draft.proxyUrl.trim();
  const proxyChange = dropsProxy ? null : proxyUrl || undefined;
  const oauthProxyChange =
    proxyChange === undefined && draft.useSystemProxy === undefined
      ? undefined
      : {
          ...(proxyChange === undefined ? {} : { proxyUrl: proxyChange }),
          ...(draft.useSystemProxy === undefined
            ? {}
            : { useSystemProxy: draft.useSystemProxy }),
        };

  return {
    draft, value, saved, initialName, selectableSites, siteId, selectedSite, availableModes, modes, managed,
    apiKeyMode, preset, skipModelFetch, manualModels, keys, accessToken, batch, defaultName,
    proxyUrl, proxyChange, oauthProxyChange, ...connectionIdentity(draft, siteId, sourceMode, value, saved),
  };
}

export type ConnectionForm = ReturnType<typeof resolveConnectionDraft>;
