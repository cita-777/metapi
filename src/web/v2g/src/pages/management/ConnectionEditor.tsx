import { useModelKeyCreation, usesManagementKey } from "../../../../domain/modelKey";
import { balanceRefreshWarning } from "../../../../domain/commandResult";
import { toast } from "@/components/ui/toast";
import { ModelKeyLimit } from "./ModelKeyLimit";
import { useCallback, useRef, useState, type ReactNode } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/controls";
import { Textarea } from "@/components/ui/primitives";
import { BrandAvatar } from "@/components/shared/BrandAvatar";
import {
  Choice,
  Editor,
  Facts,
  Field,
  FormSection,
  GuardedLink,
  SectionLink,
  ShortInput,
  Toggle,
} from "@/components/shared/ManagementUi";
import { ErrorText } from "@/components/shared/ErrorText";
import { TimeAgo } from "@/components/shared/TimeAgo";
import { cn } from "@/lib/utils";
import { invalidateDomains, useDomainResource } from "@/app/domainResources";
import { ApiError, type ApiRequestOptions } from "../../../../api";
import { createUuid } from "../../../../browser";
import { resolveConnectionLabel, siteBeside } from "../../../../domain/connectionLabel";
import { formatUsd } from "../../../../domain/displayFormat";
import { resolveProviderLabel } from "../../../../domain/enumLabels";
import { isRecord } from "../../../../valueHelpers";
import { buildBatchApiKeyConnectionName, parseBatchApiKeys } from "../../../../../shared/apiKeyBatch.js";
import { isNewApiAccessToken } from "../../../../../shared/newApiAccessToken.js";
import { detectSiteInitializationPreset } from "../../../../../shared/siteInitializationPresets.js";
import { Streak } from "../proxy-logs/Streak";
import { AccountModels, useModelsTitle } from "./AccountModels";
import { ModelScope } from "./ModelScope";
import {
  OAuthAuthorization,
  type OAuthAuthorizationResult,
} from "./OAuthAuthorization";
import { ProviderAvatar } from "./ProviderAvatar";
import { ResourceFeedback } from "./ResourceFeedback";
import {
  api,
  commandResult,
  commandWarnings,
  discoverModels,
  discoveredModelCount,
  hasSiteTokens,
  savedResourceId,
  useResourceAction,
  useSites,
  type ManagementAccount,
  type ManagementSite,
} from "./resourceQueries";
import {
  connectionKind,
  connectionLamp,
  connectionProblem,
  needsCredentialRepair,
} from "./connectionState";
import { createModelKeyPath, officialBrand } from "./siteSetup";
import { connectionModes, ordinarySiteName, requiresOAuth, siteProvider, type OrdinaryMode } from "../../../../domain/siteConnection";

const CREATE_SITE_OPTION = "__create_site__";

type SavedProgress = {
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
  result?: Record<string, unknown>;
};

const MODE_HINTS: Record<string, string> = {
  apikey: "通常以 sk- 开头，只能调用模型",
  session: "可用操作取决于站点授予的权限",
  password: "登录失效时会自动重新登录",
};

// 根据服务器返回的原因，说明如何在当前表单中重试。
const SITE_REFUSALS = {
  "needs-user-id": "这个站点还需要平台用户 ID，请填写后重试",
  "invalid-user-id": "平台用户 ID 和凭据不匹配，请核对后重试",
  "shield-blocked":
    "站点开启了防护验证，不能用账号凭据连接。请在站点后台创建 API Key，再用 API Key 方式添加。",
};

function credentialResult(value: unknown): Record<string, unknown> {
  if (isRecord(value)) {
    for (const [flag, message] of Object.entries(SITE_REFUSALS))
      if (value.reason === flag || value.code === flag || (flag === 'shield-blocked' && value.shieldBlocked === true)) throw new Error(message);
    if (value.verified === false) throw new Error(value.reason === 'invalid-access-token' ? '访问令牌无效或已过期' : '凭据没有通过验证，请再试一次');
  }
  return commandResult(value);
}

function requireIdentityRevision(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value <= 0)
    throw new Error("服务器未返回已提交的身份代次，请重新读取连接");
  return value;
}

const MODE_LABELS: Record<string, string> = {
  apikey: "API Key",
  session: "站点级访问令牌",
  password: "账号密码",
};

/** 连接名称下面的几项事实。名称里已经说了是哪一种时不再写。 */
function ConnectionFacts({ account, name }: { account: ManagementAccount; name: string }) {
  const kind = connectionKind(account);
  const site = siteBeside(name, account.site.name);
  return (
    <Facts>
      {account.status === "disabled" ? (
        <span className="font-semibold">已停用</span>
      ) : (
        account.site.status === "disabled" && <span className="font-semibold">站点已停用</span>
      )}
      {site && <span translate="no" className="max-w-full truncate">{site}</span>}
      {!name.startsWith(kind) && <span>{kind === "账号" ? "站点账号" : kind}</span>}
      {account.balance != null && <span>{`余额 ${formatUsd(account.balance)}`}</span>}
      {account.balanceUsed != null && <span>{`累计消费 ${formatUsd(account.balanceUsed)}`}</span>}
    </Facts>
  );
}

/** 为什么不能用，或者为什么变慢。卡片上只放得下简短的原因，完整内容和站点的原文在这里看。 */
function Notice({
  state,
  action,
  children,
}: {
  state: "warn" | "error";
  /** 马上能做的一件事，放在原因旁边。 */
  action?: ReactNode;
  children: ReactNode;
}) {
  return (
    <div
      className={cn(
        "flex flex-wrap items-center justify-between gap-x-4 gap-y-1 rounded-control px-4 py-3 text-sm",
        state === "error"
          ? "bg-[var(--cb-down-soft)] text-[var(--cb-down)]"
          : "bg-[var(--cb-warn-soft)] text-[var(--cb-warn)]",
      )}
    >
      <p role="status" className="min-w-0 break-words">{children}</p>
      {action}
    </div>
  );
}

export function ConnectionEditor({
  value,
  oauth = false,
  siteId: initialSiteId,
  availableSites,
  provider: initialProvider = "",
  onClose,
  onSaved,
  onCreateSite,
  live = value,
  onCheck,
  checking = false,
  models,
}: {
  value?: ManagementAccount;
  oauth?: boolean;
  siteId?: string;
  availableSites?: readonly ManagementSite[];
  /** 新建订阅账号时先选好的提供商。 */
  provider?: string;
  onClose: () => void;
  /** 保存全部完成后调用；不传时直接关闭。 */
  onSaved?: () => void;
  onCreateSite?: () => void;
  /** 列表里最新的这一行。打开以后状态和余额会变，表单里的内容不跟着变。 */
  live?: ManagementAccount;
  /** 重新检测这个连接现在能不能用。 */
  onCheck?: () => void;
  checking?: boolean;
  /** 面板的第二层：这个连接有哪些模型。 */
  models?: {
    open: boolean;
    onOpen: (open: boolean) => void;
    /** 和订阅账号共用的站点，不能在这里禁用整个站点的模型。 */
    sharedSite?: boolean;
  };
}) {
  const oauthMode = oauth || Boolean(value?.oauthProvider);
  const modelsTitle = useModelsTitle();
  const sites = useSites(!availableSites && (!oauthMode || Boolean(value)));
  const siteRows = availableSites ?? sites.data;
  const initialName = value ? resolveConnectionLabel(value).label : "";
  const sourceMode: string = oauthMode ? "oauth" : value && hasSiteTokens(value) ? "session" : "apikey";
  const [draft, setDraft] = useState({
    name: initialName,
    note: value?.note ?? "",
    isPinned: value?.isPinned ?? false,
    sortOrder: value?.sortOrder ?? 0,
    unitCost: value?.unitCost == null ? "" : String(value.unitCost),
    siteId: String(value?.siteId ?? initialSiteId ?? ""),
    mode: sourceMode,
    provider: oauthMode ? (value?.oauthProvider ?? initialProvider) : "",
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
  });
  const providers = useDomainResource(
    ["oauth"],
    (signal) => api.listOAuthProviders({ signal }),
    { enabled: oauthMode },
  );
  const oauthDetail = useDomainResource(
    ["oauth", "accounts"],
    async (signal) => {
      const page = await api.listOAuthConnections(
        { accountId: value?.id, limit: 1 },
        { signal },
      );
      return page.items.find(item => item.accountId === value?.id && item.identityRevision === value.identityRevision) ?? null;
    },
    { resourceKey: value ? [value.id, value.identityRevision].join("-") : "new", enabled: Boolean(value?.oauthProvider) },
  );
  const [editedModels, setEditedModels] = useState<string[] | null>(null);
  const [authorization, setAuthorization] =
    useState<OAuthAuthorizationResult | null>(null);
  const [userIdRequired, setUserIdRequired] = useState(false);
  const [saved, setSaved] = useState<SavedProgress | null>(null);
  const action = useResourceAction();
  const operationKey = useRef(createUuid());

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
  const modelKeyCreation = useModelKeyCreation(managed ? Number(siteId) : 0);
  const panel = !managed && modes.includes("session");
  const sub2api = selectedSite?.platform === "sub2api";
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
  const useSystemProxy =
    oauthMode &&
    (draft.useSystemProxy ?? oauthDetail.data?.useSystemProxy === true);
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

  const signature = JSON.stringify([
    siteId,
    draft.mode,
    draft.provider,
    draft.accessToken,
    draft.platformUserId,
    proxyUrl,
    draft.clearProxy,
    draft.useSystemProxy,
  ]);
  const identity = JSON.stringify([
    Number(siteId),
    draft.mode === "password" ? "session" : draft.mode,
    draft.provider,
  ]);
  const credentialSignature = JSON.stringify([
    apiKeyMode ? accessToken : draft.accessToken,
    draft.platformUserId,
    draft.refreshToken,
    draft.tokenExpiresAt,
    ...(draft.mode === "password" ? [draft.username, draft.password] : []),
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

  const patch = (change: Partial<typeof draft>) => {
    setDraft((previous) => ({ ...previous, ...change }));
  };
  const changeTarget = (change: Partial<typeof draft>) => {
    // 切换站点或凭据类型时，上一份凭据和手填模型不能带到新的目标。
    patch({
      autoCreateModelKey: true, limitUsd: "", accessToken: "", username: "", password: "", platformUserId: "",
      refreshToken: "", tokenExpiresAt: "", skipModelFetch: undefined, projectId: "",
      ...change,
    });
    setEditedModels(null);
    setAuthorization(null);
    setUserIdRequired(false);
    operationKey.current = createUuid();
  };
  // 能力可能在站点首次加载或刷新时变更，表单不能保留已不支持的方式。
  if (!oauthMode && modes.length && !modes.some((mode) => mode === draft.mode)) {
    changeTarget({ mode: modes[0] });
  }
  /** 站点要求平台用户 ID 时，把这一项从高级设置移到凭据下面。 */
  const checkCredential = (result: unknown) => {
    if (isRecord(result) && ["needs-user-id", "invalid-user-id"].includes(String(result.reason ?? result.code)))
      setUserIdRequired(true);
    return credentialResult(result);
  };
  const onAuthorized = useCallback((result: OAuthAuthorizationResult) => {
    setAuthorization(result);
    if (!result.prepared) invalidateDomains(["oauth", "accounts", "sites"]);
  }, []);

  const save = async (
    options: ApiRequestOptions,
  ): Promise<Record<string, unknown>> => {
    const snapshot = JSON.stringify({ draft, siteId, manualModels });
    if (
      saved?.signature === snapshot &&
      (!authorization || authorization.sessionId === saved.authorizationSessionId)
    )
      return saved.result ?? { success: true, id: saved.id };
    const draftSignature = JSON.stringify(draft);
    const name = draft.name.trim() || defaultName;
    if (value && !name) throw new Error("请填写连接名称");
    // 没有名称的旧连接标题上写的是用户名或编号，没改过就不替它存成名称。
    const submittedName = value && name === initialName ? value.displayName : name;
    const metadata = {
      ...(submittedName ? { displayName: submittedName } : {}),
      // API Key 连接没有平台用户名，写入名称后，路由和日志里才不会只显示编号。
      ...(submittedName && apiKeyMode ? { username: submittedName } : {}),
      note: draft.note,
      isPinned: draft.isPinned,
      sortOrder: draft.sortOrder,
      unitCost: draft.unitCost === "" ? null : Number(draft.unitCost),
      ...(draft.status === "expired" ? {} : { status: draft.status === "active" ? "active" as const : "disabled" as const }),
      checkinEnabled: !managed && draft.checkin && !apiKeyMode && draft.mode !== "oauth",
    };
    // 服务器没有在这次保存里读取模型时补上这一步，否则启用后仍是 0 个模型。
    const finish = async (
      id: number,
      revision: number,
      discoveryPending: boolean,
      receipt: Record<string, unknown> = {},
    ) => ({
      ...receipt,
      success: true,
      id,
      ...(discoveryPending &&
      receipt.coverageRefresh === undefined &&
      draft.status !== "disabled"
        ? await discoverModels(id, revision, options)
        : {}),
    });

    if (draft.mode === "oauth") {
      if (identityChanged && !authorization?.prepared)
        throw new Error("请先完成目标 OAuth 授权");
      const newAuthorization =
        authorization && authorization.sessionId !== saved?.authorizationSessionId
          ? authorization
          : null;
      const committed = newAuthorization?.prepared
        ? await api.commitOAuthIdentity(newAuthorization.sessionId, options)
        : undefined;
      const id = currentAccountId ?? authorization?.accountId;
      if (committed && committed.resourceId !== id) throw new Error("授权结果与当前连接不一致，请重新授权");
      if (!id) throw new Error("OAuth 未返回连接 ID");
      if (authorization && authorization.accountId !== id)
        throw new Error("授权结果与当前连接不一致，请重新授权");
      const committedState: SavedProgress = {
        id,
        signature: "",
        revision: requireIdentityRevision(
          committed?.revision ??
            (newAuthorization
              ? newAuthorization.identityRevision
              : currentRevision),
        ),
        identity,
        credentialSignature,
        authorizationSessionId: authorization?.sessionId ?? saved?.authorizationSessionId,
        // 新授权先以停用状态保存，更换身份也不读取模型；重新授权时服务器已经读过。
        discoveryPending: Boolean(
          saved?.discoveryPending ||
          committed ||
          (!value && newAuthorization) ||
          enablesWithoutModels,
        ),
      };
      setSaved(committedState);
      const updated =
        saved?.draftSignature === draftSignature && !newAuthorization
          ? { identityRevision: committedState.revision }
          : await api.updateManagementAccount(
              id,
              { ...metadata, expectedIdentityRevision: requireIdentityRevision(committedState.revision) },
              options,
            );
      const revision = requireIdentityRevision(
        commandResult(updated).identityRevision,
      );
      const configured = { ...committedState, revision, draftSignature };
      setSaved(configured);
      if (
        oauthProxyChange !== undefined &&
        // 新建和重绑已随本次授权保存代理。只有单独编辑或显式更换身份还需应用设置。
        (!newAuthorization || newAuthorization.prepared) &&
        (saved?.proxy !== JSON.stringify(oauthProxyChange) || newAuthorization)
      )
        commandResult(
          await api.updateOAuthConnectionProxy(id, { ...oauthProxyChange, expectedIdentityRevision: revision }, options),
        );
      setSaved({
        ...configured,
        signature: snapshot,
        proxy: JSON.stringify(oauthProxyChange),
      });
      return finish(id, revision, configured.discoveryPending === true);
    }

    if (!selectedSite) throw new Error("请选择所属站点");
    if (!modes.some((mode) => mode === draft.mode)) throw new Error("请选择站点支持的连接方式");
    if (draft.mode === "password" && (!draft.username.trim() || !draft.password))
      throw new Error("请填写用户名和密码");
    if (!managed && apiKeyMode && keys.some(isNewApiAccessToken))
      throw new Error("这是站点级访问令牌，不是 API Key");
    if (draft.mode !== "password" && !accessToken) {
      if (identityChanged)
        throw new Error("更换站点或连接方式后，请填写新的凭据");
      // 编辑时留空沿用原凭据。只输入分隔符时要提示补填 Key。
      if (!currentAccountId || draft.accessToken.trim())
        throw new Error(
          apiKeyMode ? "请填写 API Key" : managed ? "请填写管理 Key" : "请填写访问令牌或 Cookie",
        );
    }
    if (currentAccountId && keys.length > 1)
      throw new Error("一个连接只能保存一个 API Key；要添加更多，请新建连接");
    const credential = {
      siteId: selectedSite.id,
      credentialMode: apiKeyMode ? ("apikey" as const) : ("session" as const),
      accessToken,
      platformUserId: draft.platformUserId
        ? Number(draft.platformUserId)
        : undefined,
      proxyUrl: proxyUrl || undefined,
    };
    const login = {
      siteId: selectedSite.id,
      username: draft.username,
      password: draft.password,
      proxyUrl: proxyUrl || undefined,
    };
    const explainRefusal = async (error: unknown): Promise<never> => {
      if (apiKeyMode || !(error instanceof ApiError) || !isRecord(error.payload)) throw error;
      const payload = error.payload;
      if (typeof payload.code === "string" && payload.code in SITE_REFUSALS) checkCredential(payload);
      if (isRecord(payload.error) && isRecord(payload.error.data)) checkCredential({ code: payload.error.data.reason });
      throw error;
    };

    if (currentAccountId) {
      const identityCommit = identityChanged
        ? await api.changeAccountIdentity(
            currentAccountId,
            {
              ...credential,
              expectedRevision: requireIdentityRevision(currentRevision),
              operationKey: operationKey.current,
            },
            options,
          ).catch(explainRefusal)
        : undefined;
      const discoveryPending = Boolean(
        saved?.discoveryPending || identityCommit || enablesWithoutModels,
      );
      if (identityCommit)
        setSaved({
          id: identityCommit.resourceId,
          signature: "",
          revision: identityCommit.revision,
          identity,
          credentialSignature: draft.refreshToken ? "" : credentialSignature,
          discoveryPending,
        });
      const credentialsChanged =
        credentialSignature !== saved?.credentialSignature && !identityCommit;
      const revision = requireIdentityRevision(
        identityCommit?.revision ?? currentRevision,
      );
      // 普通保存接口不接受平台用户 ID，改了它要连同凭据一起重新绑定。
      const rebindsUserId =
        draft.mode === "session" &&
        credentialsChanged &&
        draft.platformUserId !== "" &&
        draft.platformUserId !== String(value?.platformUserId ?? "");
      if (rebindsUserId && !accessToken)
        throw new Error("更换平台用户 ID 时，请同时填写新的凭据");
      const replacingApiKey =
        apiKeyMode && Boolean(accessToken) && credentialsChanged && !rebindsUserId;
      // 更换 API Key 前先验证，没通过不覆盖原有可用 Key；没有模型列表接口的站点可以跳过。
      if (
        replacingApiKey &&
        !skipModelFetch &&
        saved?.draftSignature !== draftSignature
      ) {
        checkCredential(
          await api.verifyAccount(
            // 没改代理时不提交，由服务器沿用连接保存的代理。
            { ...credential, accountId: currentAccountId, proxyUrl: proxyChange },
            options,
          ),
        );
      }
      const loggedIn =
        draft.mode === "password" && credentialsChanged
          ? checkCredential(
              await api.loginManagementAccount(
                { accountId: currentAccountId, ...login, ...metadata, expectedIdentityRevision: revision, proxyUrl: proxyChange },
                options,
              ),
            )
          : undefined;
      const updated: Record<string, unknown> = loggedIn
        ? {
            coverageRefresh: loggedIn.coverageRefresh,
            identityRevision: loggedIn.identityRevision, initialization: loggedIn.initialization,
          }
        : saved?.draftSignature === draftSignature && !identityCommit
          ? { identityRevision: revision }
          : commandResult(
              await api.updateManagementAccount(
                currentAccountId,
                {
                  ...metadata,
                  expectedIdentityRevision: revision,
                  ...(proxyChange === undefined
                    ? {}
                    : { proxyUrl: proxyChange }),
                  ...(accessToken && credentialsChanged && !rebindsUserId
                    ? apiKeyMode
                      ? { apiToken: accessToken }
                      : { accessToken }
                    : {}),
                  ...(!apiKeyMode &&
                  !rebindsUserId &&
                  draft.refreshToken &&
                  (credentialsChanged || identityCommit)
                    ? {
                        refreshToken: draft.refreshToken,
                        tokenExpiresAt: Number(draft.tokenExpiresAt) || undefined,
                      }
                    : {}),
                },
                options,
              ).catch(explainRefusal),
            );
      // 代理等设置先保存，站点验证新凭据时才会用上。
      if (rebindsUserId && !loggedIn) {
        const rebound = await api.replaceAccountSession(
          currentAccountId,
          {
            accessToken,
            platformUserId: Number(draft.platformUserId),
            status: draft.status === "disabled" ? "disabled" : "active",
            refreshToken: draft.refreshToken || undefined,
            tokenExpiresAt: Number(draft.tokenExpiresAt) || undefined,
            expectedIdentityRevision: requireIdentityRevision(
              updated.identityRevision,
            ),
          },
          options,
        ).catch(explainRefusal);
        updated.identityRevision = rebound.identityRevision;
        updated.initialization = rebound.initialization;
      }
      const { coverageRefresh } = updated;
      const progress: SavedProgress = {
        id: currentAccountId,
        signature: "",
        revision: requireIdentityRevision(updated.identityRevision),
        identity,
        credentialSignature,
        draftSignature,
        discoveryPending:
          coverageRefresh === undefined
            ? discoveryPending
            : commandWarnings({ coverageRefresh }).length > 0,
        // 新建后还有未完成的后台初始化时，重试要继续等它。
        result:
          !credentialsChanged && !identityCommit ? saved?.result : undefined,
      };
      setSaved(progress);
      if (manualModels.length)
        commandResult(
          await api.addAccountAvailableModels(
            currentAccountId,
            manualModels,
            options,
          ),
        );
      setSaved({ ...progress, signature: snapshot });
      return finish(
        currentAccountId,
        requireIdentityRevision(progress.revision),
        progress.discoveryPending === true,
        {
          ...progress.result,
          ...(updated.initialization !== undefined && { initialization: updated.initialization }),
          ...(coverageRefresh === undefined ? {} : { coverageRefresh }),
        },
      );
    }

    const create = (key: string, label?: string) => {
      return api.createAccount({
        ...credential,
        ...metadata,
        accessToken: key,
        ...(label && { username: label, displayName: label }),
        ...(managed && !apiKeyMode ? {
          autoCreateModelKey: draft.autoCreateModelKey,
          ...(draft.autoCreateModelKey ? modelKeyCreation(draft.limitUsd) : {}),
        } : {}),
        ...(skipModelFetch ? { skipModelFetch } : {}),
        refreshToken: draft.refreshToken || undefined,
        tokenExpiresAt: Number(draft.tokenExpiresAt) || undefined,
      }, options);
    };
    const createMany = async () => {
      const items: Record<string, unknown>[] = [];
      for (const [index, key] of keys.entries()) {
        try {
          const username = buildBatchApiKeyConnectionName(submittedName, index, keys.length);
          const saved = await create(key, username);
          items.push({ index, status: 'created', id: saved.accountId, username, initialization: saved.initialization });
        } catch (error) {
          if (options.signal?.aborted) throw error;
          const confirmed = error instanceof ApiError && error.status !== 408;
          items.push({ index: confirmed ? index : undefined, status: 'failed', message: error instanceof Error ? error.message : '操作失败' });
          if (!confirmed) {
            for (let next = index + 1; next < keys.length; next++) items.push({ status: 'failed', index: next, message: '尚未提交' });
            break;
          }
        }
      }
      return { batch: true, items, createdCount: items.filter(item => item.status === 'created').length };
    };
    const result = checkCredential(
      draft.mode === "password"
        ? await api.loginManagementAccount({ ...login, ...metadata }, options)
        : batch ? await createMany() : await create(accessToken).catch(explainRefusal),
    );
    if (result.batch === true) {
      const items = Array.isArray(result.items)
        ? result.items.filter(isRecord)
        : [];
      // 只留下添加失败的 Key，再次保存不会重复创建。
      patch({
        accessToken: items
          .flatMap((item) =>
            item.status === "failed" && typeof item.index === "number"
              ? (keys[item.index] ?? [])
              : [],
          )
          .join("\n"),
      });
      if (manualModels.length)
        for (const item of [...items]) {
          if (item.status !== "created" || typeof item.id !== "number") continue;
          try {
            commandResult(
              await api.addAccountAvailableModels(
                item.id,
                manualModels,
                options,
              ),
            );
          } catch (error) {
            if (options.signal?.aborted) throw error;
            items.push({
              id: item.id,
              status: "failed",
              message:
                error instanceof Error ? error.message : "手工模型添加失败",
            });
          }
        }
      return { ...result, items };
    }
    const progress: SavedProgress = {
      id: savedResourceId({ id: result.accountId }),
      signature: "",
      identity,
      credentialSignature,
      draftSignature,
    };
    setSaved(progress);
    const configured = {
      ...progress,
      revision: requireIdentityRevision(result.identityRevision),
      result,
    };
    setSaved(configured);
    if (manualModels.length)
      commandResult(
        await api.addAccountAvailableModels(
          configured.id,
          manualModels,
          options,
        ),
      );
    setSaved({ ...configured, signature: snapshot });
    return result;
  };

  const savedMessage = (completed: Record<string, unknown>) => {
    if (managed && !apiKeyMode && !draft.autoCreateModelKey && !value) return "还没有可用于转发的模型 Key，请到令牌页新建或粘贴";
    if (completed.reusedAccount === true)
      return "这个账号已有连接，凭据已更新";
    const label = value ? "连接已保存" : "连接已添加";
    const count = discoveredModelCount(completed);
    return count === undefined ? label : `${label}，发现 ${count} 个模型`;
  };
  const submit = () => {
    void action
      .run(
        save,
        ["accounts", "sites", "tokens", "oauth", "models", "routes"],
        savedMessage,
      )
      .then((result) => {
        if (!result) return;
        const receipt = commandResult(result);
        // 只有余额未刷新时，连接已经可用，无需重新提交凭据或重新发现模型。
        if (commandWarnings(receipt, { excludeBalance: true }).length === 0) {
          const balance = balanceRefreshWarning(isRecord(receipt.taskResult) ? receipt.taskResult : receipt);
          if (balance) toast.info(balance);
          if (onSaved) onSaved();
          else onClose();
          return;
        }
        // 连接已保存，但模型没有读到。再次保存时重新提交凭据并读取，不能沿用这次的结果。
        setSaved(
          (previous) =>
            previous && {
              ...previous,
              signature: "",
              credentialSignature: "",
              draftSignature: undefined,
              discoveryPending: true,
              result: undefined,
            },
        );
      });
  };
  // 新的订阅账号要先授权，授权完成后才有内容可以保存。
  const awaitingAuthorization =
    draft.mode === "oauth" && !currentAccountId && !authorization;

  // 变更授权提供商时由服务端登记的宿主决定目标，不能任意指定普通站点。
  const providerSite = (provider: string) => siteRows?.find((site) => siteProvider(site) === provider);
  const choices = providers.data?.providers.filter((entry) =>
    entry.enabled && (!currentAccountId || entry.provider === draft.provider || providerSite(entry.provider)),
  ) ?? [];
  const provider = choices.find((entry) => entry.provider === draft.provider);
  const userIdField = (
    <Field label="平台用户 ID" hint="可以在站点的个人设置里查看">
      <Input
        type="number"
        min={1}
        value={draft.platformUserId}
        onChange={(event) => patch({ platformUserId: event.target.value })}
      />
    </Field>
  );
  const nameField = (
    <Field label="连接名称">
      <Input
        translate="no"
        placeholder={defaultName || undefined}
        value={draft.name}
        onChange={(event) => patch({ name: event.target.value })}
      />
    </Field>
  );
  const switches = (
    <>
      <Toggle
        label="启用连接"
        checked={draft.status !== "disabled"}
        onChange={(enabled) =>
          patch({ status: enabled ? "active" : "disabled" })
        }
      />
      {!managed && !apiKeyMode && draft.mode !== "oauth" && (
        <Toggle
          label="自动签到"
          checked={draft.checkin}
          onChange={(checkin) => patch({ checkin })}
        />
      )}
    </>
  );
  const skipField = !managed && apiKeyMode &&
    (!value || (!identityChanged && draft.accessToken.trim() !== "")) && (
      <Toggle
        label="跳过模型列表验证"
        hint="站点没有模型列表接口时打开"
        checked={skipModelFetch}
        onChange={(next) => patch({ skipModelFetch: next })}
      />
    );
  // 已有的 API Key 连接没有修改这一项的接口。
  const optionalUserId = panel && !sub2api &&
    ((apiKeyMode && (!value || identityChanged)) || draft.mode === "session") &&
    !userIdRequired &&
    userIdField;

  const siteField = !oauthMode &&
    (siteRows && selectableSites.length === 0 ? (
      <div className="cb-well flex flex-wrap items-center justify-between gap-3 rounded-control py-2 pr-2 pl-4 text-sm">
        <p>还没有站点</p>
        {onCreateSite && (
          <Button type="button" size="sm" onClick={onCreateSite}>
            添加站点
          </Button>
        )}
      </div>
    ) : (
      <Field label="所属站点">
        <Choice
          label="所属站点"
          placeholder="选择站点"
          value={siteId}
          options={[
            ...selectableSites.map((site) => ({
              value: String(site.id),
              label: ordinarySiteName(site),
              translate: false,
            })),
            ...(!value && onCreateSite
              ? [{ value: CREATE_SITE_OPTION, label: "其他站点" }]
              : []),
          ]}
          onChange={(target) => {
            if (target === CREATE_SITE_OPTION) {
              onCreateSite?.();
              return;
            }
            if (target === siteId) return;
            const next = selectableSites.find((site) => String(site.id) === target);
            const allowed = availableModes(next);
            changeTarget({
              siteId: target,
              mode: allowed.find((mode) => mode === draft.mode) ?? allowed[0] ?? "apikey",
            });
          }}
        />
      </Field>
    ));
  const modeLabel = (mode: string) => managed && mode === "session" ? "管理 Key" : MODE_LABELS[mode];
  const modeField = !oauthMode && modes.length > 1 && (
    <Field group label="连接方式" hint={managed ? undefined : MODE_HINTS[draft.mode]}>
      <Choice
        tiles
        label="连接方式"
        value={draft.mode}
        options={modes.map((mode) => ({ value: mode, label: modeLabel(mode) }))}
        onChange={(mode) => {
          if (mode !== draft.mode) changeTarget({ mode, username: value?.username ?? "" });
        }}
      />
    </Field>
  );

  const oauthFields = (
    <>
      <Field
        group
        label="授权提供商"
        hint={
          providers.data?.providers.every((entry) => !entry.enabled)
            ? "授权回调端口被其他程序占用，关闭它后重启 Metapi"
            : undefined
        }
      >
        <Choice
          tiles
          label="授权提供商"
          value={draft.provider}
          options={choices.map((entry) => ({
            value: entry.provider,
            // 旁边就是名称，图标不用再读一遍。
            icon: (
              <span aria-hidden="true" className="flex">
                <ProviderAvatar provider={entry.provider} size={18} onInk={entry.provider === draft.provider} />
              </span>
            ),
            ...resolveProviderLabel(entry.provider, providers.data?.providers),
          }))}
          onChange={(next) => {
            if (next === draft.provider) return;
            const destination = currentAccountId ? providerSite(next) : undefined;
            if (currentAccountId && !destination) return;
            changeTarget({ provider: next, siteId: destination ? String(destination.id) : "" });
          }}
        />
      </Field>
      {provider?.requiresProjectId && (
        <Field label="项目 ID">
          <Input
            value={draft.projectId}
            onChange={(event) => {
              patch({ projectId: event.target.value });
              setAuthorization(null);
            }}
          />
        </Field>
      )}
      <OAuthAuthorization
        key={`${signature}:${draft.projectId}:${value?.id}:${value?.identityRevision}`}
        provider={provider?.provider ?? ""}
        projectId={draft.projectId}
        proxyUrl={draft.clearProxy ? null : proxyUrl}
        useSystemProxy={draft.useSystemProxy}
        identityChange={
          currentAccountId &&
          currentRevision !== undefined &&
          identityChanged
            ? {
                accountId: currentAccountId,
                siteId: Number(siteId),
                expectedRevision: currentRevision,
              }
            : undefined
        }
        rebindAccountId={!identityChanged ? currentAccountId : undefined}
        expectedIdentityRevision={currentRevision}
        completedMessage={
          currentAccountId ? undefined : "授权已完成，点“添加连接”启用"
        }
        onReset={() => setAuthorization(null)}
        onAuthorized={onAuthorized}
      />
    </>
  );
  const passwordFields = (
    <>
      <Field label={sub2api ? "邮箱" : "用户名"}>
        <Input
          type={sub2api ? "email" : "text"}
          autoComplete="username"
          required
          value={draft.username}
          onChange={(event) => patch({ username: event.target.value })}
        />
      </Field>
      <Field label="密码">
        <Input
          type="password"
          autoComplete="new-password"
          required
          value={draft.password}
          onChange={(event) => patch({ password: event.target.value })}
        />
      </Field>
    </>
  );
  const managedFields = (
    <>
      <Field label="管理 Key">
        <Input type="password" autoComplete="off" value={draft.accessToken}
          placeholder={value && !identityChanged ? "留空则不修改" : undefined}
          onChange={(event) => patch({ accessToken: event.target.value })} />
      </Field>
      {!currentAccountId && (
        <>
          <Toggle label="自动创建模型 Key" checked={draft.autoCreateModelKey}
            onChange={(autoCreateModelKey) => patch({ autoCreateModelKey })} />
          {draft.autoCreateModelKey
            ? <ModelKeyLimit value={draft.limitUsd} onChange={(limitUsd) => patch({ limitUsd })} />
            : <p className="text-sm">还没有可用于转发的模型 Key，请到令牌页新建或粘贴</p>}
        </>
      )}
    </>
  );
  const secretFields = (
    <>
      <Field label={apiKeyMode ? "API Key" : "站点级访问令牌"}>
        <Textarea
          // 新建时可以一次粘贴很多个，已有的连接只有一个。
          className={value ? "min-h-16" : undefined}
          autoComplete="off"
          autoFocus={
            (!value && Boolean(initialSiteId)) ||
            Boolean(value && needsCredentialRepair(value))
          }
          spellCheck={false}
          placeholder={
            value && !identityChanged
              ? needsCredentialRepair(value)
                ? apiKeyMode
                  ? "新的 API Key"
                  : "新的凭据"
                : "留空则不修改"
              : apiKeyMode && !value
                ? "每行一个，可以一次添加多个"
                : undefined
          }
          value={draft.accessToken}
          onChange={(event) => patch({ accessToken: event.target.value })}
        />
      </Field>
      {!managed && apiKeyMode && keys.some(isNewApiAccessToken) && (
        <div className="cb-well flex flex-wrap items-center justify-between gap-3 rounded-control py-2 pr-2 pl-4 text-sm">
          <p role="status">
            {keys.length === 1
              ? "这是站点级访问令牌，不是 API Key"
              : "这里面有站点级访问令牌，请删掉它，另外单独添加"}
          </p>
          {keys.length === 1 && panel && (
            <Button
              type="button"
              size="sm"
              // 只换方式，已经粘贴的令牌保留。
              onClick={() => {
                patch({ mode: "session", accessToken: keys[0] });
                operationKey.current = createUuid();
              }}
            >
              改用站点级访问令牌
            </Button>
          )}
        </div>
      )}
      {panel && userIdRequired && userIdField}
      {preset && skipModelFetch && (
        <p role="status" className="text-xs text-muted-foreground">
          已填好 <span>{preset.label}</span> 的推荐模型，可以在高级设置里修改
        </p>
      )}
      {sub2api && draft.mode === "session" && (
        <>
          <Field label="刷新令牌（可选）">
            <Input
              type="password"
              autoComplete="off"
              value={draft.refreshToken}
              onChange={(event) =>
                patch({ refreshToken: event.target.value })
              }
            />
          </Field>
          <Field inline label="Token 到期时间戳">
            <ShortInput
              type="number"
              value={draft.tokenExpiresAt}
              onChange={(event) =>
                patch({ tokenExpiresAt: event.target.value })
              }
            />
          </Field>
        </>
      )}
    </>
  );
  const credentialFields = draft.mode === "oauth"
    ? oauthFields
    : !selectedSite
      ? null
      : draft.mode === "password"
        ? passwordFields
        : managed && !apiKeyMode ? managedFields : secretFields;

  const canClearProxy = Boolean(value?.hasProxy) && !identityChanged && !useSystemProxy;
  const folds = (
    <>
      {!value && draft.mode !== "oauth" && (
        <FormSection
          title="补充模型"
          summary={manualModels.map((model) => <span key={model} translate="no">{model}</span>)}
        >
          <ModelScope
            bare
            label="手动补充模型"
            hint="站点没有列出、但可以使用的模型"
            values={manualModels}
            onChange={setEditedModels}
          />
        </FormSection>
      )}
      <FormSection
        title="代理"
        plain="没有设置"
        summary={[
          useSystemProxy
            ? "系统代理"
            : (proxyUrl || (canClearProxy && !draft.clearProxy)) && "单独的代理",
        ]}
      >
        {oauthMode && (
          <Toggle
            label="使用系统代理"
            hint={
              providers.data?.defaults?.systemProxyConfigured === false
                ? "系统代理还没有设置，在系统设置里填写"
                : undefined
            }
            checked={useSystemProxy}
            onChange={(next) => {
              patch({ useSystemProxy: next });
              setAuthorization(null);
            }}
          />
        )}
        {!useSystemProxy && (
          <Field
            bare={!oauthMode && !canClearProxy}
            label="代理地址"
            hint={
              identityChanged && value?.hasProxy
                ? "原来的代理不会保留，需要时请重新填写"
                : undefined
            }
          >
            <Input
              autoComplete="off"
              placeholder={
                value?.hasProxy && !identityChanged
                  ? "已配置，留空则不修改"
                  : "http://127.0.0.1:7890"
              }
              disabled={draft.clearProxy}
              value={draft.proxyUrl}
              onChange={(event) => {
                patch({ proxyUrl: event.target.value });
                setAuthorization(null);
              }}
            />
          </Field>
        )}
        {canClearProxy && (
          <Toggle
            label="清除已配置的代理"
            checked={draft.clearProxy}
            onChange={(clearProxy) => {
              patch({ clearProxy });
              setAuthorization(null);
            }}
          />
        )}
      </FormSection>
      <FormSection
        title="备注、排序和成本"
        summary={[
          draft.isPinned && "已置顶",
          draft.unitCost !== "" && `成本 ${Number(draft.unitCost)}`,
          draft.note.trim() && <span translate="no">{draft.note.trim()}</span>,
        ]}
      >
        <Field label="备注">
          <Textarea
            value={draft.note}
            onChange={(event) => patch({ note: event.target.value })}
          />
        </Field>
        <Toggle
          label="置顶连接"
          checked={draft.isPinned}
          onChange={(isPinned) => patch({ isPinned })}
        />
        <Field inline label="显示顺序" hint="数值越小越靠前">
          <ShortInput
            type="number"
            min={0}
            value={draft.sortOrder}
            onChange={(event) =>
              patch({ sortOrder: Number(event.target.value) })
            }
          />
        </Field>
        <Field inline label="单位成本">
          <ShortInput
            type="number"
            min={0}
            step="any"
            placeholder="没有填写"
            value={draft.unitCost}
            onChange={(event) => patch({ unitCost: event.target.value })}
          />
        </Field>
      </FormSection>
    </>
  );

  const brand = value && !oauthMode && officialBrand(value.site.url);
  const problem = live?.status === "active" && live.site.status === "active" ? connectionProblem(live) : "";
  const providerLabel = resolveProviderLabel(draft.provider, providers.data?.providers);
  return (
    <Editor
      title={value ? "编辑连接" : oauth ? "添加订阅账号" : "添加连接"}
      name={
        value && {
          label: "连接名称",
          value: draft.name,
          onChange: (name) => patch({ name }),
          placeholder: initialName,
          required: true,
        }
      }
      avatar={
        value && (oauthMode
          ? <ProviderAvatar provider={draft.provider} size={36} />
          : brand && <BrandAvatar model={brand} size={36} />)
      }
      description={live && <ConnectionFacts account={live} name={initialName} />}
      onClose={onClose}
      saving={action.busy}
      saveLabel={value || saved ? undefined : "添加连接"}
      savingLabel={
        value ? undefined : saved ? "正在读取模型…" : action.notice ? "正在初始化…" : "正在验证并添加…"
      }
      notice={
        saved && action.busy
          ? "连接已保存，正在读取模型，可以先关闭"
          : saved && action.error
            ? "连接已保存，再次保存会继续未完成的步骤"
            : action.notice
      }
      error={action.error}
      draft={saved || (action.notice && !draft.accessToken) ? undefined : { draft, editedModels }}
      onSave={awaitingAuthorization || (!oauthMode && !selectedSite) ? undefined : submit}
      inner={
        live && models?.open
          ? {
              content: (
                <AccountModels account={live} sharedSite={models.sharedSite} onBack={() => models.onOpen(false)} />
              ),
              onBack: () => models.onOpen(false),
            }
          : null
      }
    >
      <ResourceFeedback
        loading={!value && (sites.loading || (oauthMode && providers.loading))}
        error={sites.error ?? (oauthMode ? providers.error : null)}
      />
      {value ? (
        <>
          <Streak of={{ accountId: value.id }} />
          {value.status === "expired" && !identityChanged && (
            <Notice state="error">
              {value.oauthProvider
                ? "授权已失效，重新授权后恢复"
                : "凭据已失效，填写新的凭据并保存后恢复"}
            </Notice>
          )}
          {live && problem && (
            <Notice
              state={connectionLamp(live) === "error" ? "error" : "warn"}
              action={
                live.hasModelKey === false ? (
                  <GuardedLink className="underline" to={createModelKeyPath(live.id)}>新建或粘贴</GuardedLink>
                ) : onCheck && (
                  <Button
                    type="button"
                    variant="ghost"
                    size="xs"
                    disabled={checking}
                    onClick={onCheck}
                    // 按钮两边的留白不算进来：同一行时文字贴着右边，换到下一行时和上面的字对齐。
                    className="-mx-3 -my-1.5 text-current hover:bg-current/10 hover:text-current"
                  >
                    {checking ? "检测中…" : "重新检测"}
                  </Button>
                )
              }
            >
              <ErrorText error={problem} expandable />
              {live.runtimeHealth.checkedAt && (
                <TimeAgo
                  value={live.runtimeHealth.checkedAt}
                  label="检测时间"
                  className="ml-2.5 text-xs whitespace-nowrap opacity-75"
                />
              )}
            </Notice>
          )}
          {switches}
          {live && models && (
            <SectionLink
              title={modelsTitle}
              summary={live.modelCount > 0 ? `${live.modelCount} 个` : <span className="cb-faint">还没有读到</span>}
              onOpen={() => models.onOpen(true)}
            />
          )}
          <FormSection
            title={oauthMode ? "重新授权" : "站点和凭据"}
            defaultOpen={needsCredentialRepair(value)}
            summary={
              oauthMode
                ? [<span translate={providerLabel.translate === false ? "no" : undefined}>{providerLabel.label}</span>]
                : [
                    identityChanged && selectedSite && (
                      <span translate="no">{ordinarySiteName(selectedSite)}</span>
                    ),
                    modeLabel(draft.mode),
                    draft.accessToken.trim() && "保存后更换",
                  ]
            }
          >
            {siteField}
            {modeField}
            {identityChanged && (
              <p className="text-sm">
                请填写新的凭据。保存后，原来的令牌和通道会停用。
              </p>
            )}
            {credentialFields}
            {skipField}
            {optionalUserId}
          </FormSection>
          {folds}
        </>
      ) : (
        <>
          {siteField}
          {modeField}
          {identityChanged && (
            <p className="text-sm">
              请填写新的凭据。保存后，原来的令牌和通道会停用。
            </p>
          )}
          {credentialFields}
          <FormSection title="高级设置" plain="名称、模型、代理、备注">
            {nameField}
            {switches}
            {skipField}
            {optionalUserId}
            {folds}
          </FormSection>
        </>
      )}
    </Editor>
  );
}
