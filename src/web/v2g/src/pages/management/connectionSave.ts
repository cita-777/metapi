import { ApiError, type ApiRequestOptions } from "../../../../api";
import { getAuthSession } from "../../../../authSession";
import type { useModelKeyCreation } from "../../../../domain/modelKey";
import { isRecord } from "../../../../valueHelpers";
import { invalidateDomains } from "@/app/domainResources";
import { buildBatchApiKeyConnectionName } from "../../../../../shared/apiKeyBatch.js";
import { isNewApiAccessToken } from "../../../../../shared/newApiAccessToken.js";
import type { ConnectionForm, SavedProgress } from "./connectionDraft";
import type { OAuthAuthorizationResult } from "./OAuthAuthorization";
import { api, commandResult, commandWarnings, discoverModels, savedResourceId } from "./resourceQueries";

interface SaveRequest {
  form: ConnectionForm;
  options: ApiRequestOptions;
  authorization: OAuthAuthorizationResult | null;
  operationKey: string;
  modelKeyCreation: ReturnType<typeof useModelKeyCreation>;
  setSaved(progress: SavedProgress): void;
  requireUserId(): void;
  keepKeys(keys: string): void;
}

// 根据服务器返回的原因，说明如何在当前表单中重试。
const SITE_REFUSALS = {
  "needs-user-id": "这个站点还需要平台用户 ID，请填写后重试",
  "invalid-user-id": "平台用户 ID 和凭据不匹配，请核对后重试",
  "shield-blocked":
    "站点开启了防护验证，不能用账号凭据连接。请在站点后台创建 API Key，再用 API Key 方式添加。",
};

function credentialResult(value: unknown, requireUserId: () => void): Record<string, unknown> {
  if (isRecord(value)) {
    if (["needs-user-id", "invalid-user-id"].includes(String(value.reason ?? value.code))) requireUserId();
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

function prepareSave(request: SaveRequest, snapshot: string) {
  const { draft, initialName, value, apiKeyMode, managed, defaultName, accessToken } = request.form;
  const credentialSignature = JSON.stringify([
    apiKeyMode ? accessToken : draft.accessToken,
    draft.platformUserId,
    draft.refreshToken,
    draft.tokenExpiresAt,
    ...(draft.mode === "password" ? [draft.username, draft.password] : []),
  ]);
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
  return { ...request, snapshot, draftSignature, credentialSignature, submittedName, metadata };
}
type Submission = ReturnType<typeof prepareSave>;

export async function saveConnection(request: SaveRequest): Promise<Record<string, unknown>> {
  const { authorization, form } = request;
  const { draft, saved, siteId, manualModels, currentAccountId } = form;
  const snapshot = JSON.stringify({ draft, siteId, manualModels });
  if (
    saved?.signature === snapshot &&
    (!authorization || authorization.sessionId === saved.authorizationSessionId)
  )
    return saved.result ?? { success: true, id: saved.id };

  const submission = prepareSave(request, snapshot);
  if (draft.mode === "oauth") return saveOAuth(submission);
  const ordinary = prepareOrdinary(submission);
  return currentAccountId ? editConnection(ordinary, currentAccountId) : createConnection(ordinary);
}

// 服务器没有在这次保存里读取模型时补上这一步，否则启用后仍是 0 个模型。
async function finish(
  { form, options }: SaveRequest, id: number, revision: number, discoveryPending: boolean,
  receipt: Record<string, unknown> = {},
) {
  const needsDiscovery = discoveryPending && receipt.coverageRefresh === undefined && form.draft.status !== "disabled";
  return { ...receipt, success: true, id, ...(needsDiscovery ? await discoverModels(id, revision, options) : {}) };
}

async function saveOAuth(input: Submission) {
  const { form, options, authorization, metadata, draftSignature, credentialSignature, snapshot, setSaved } = input;
  const { value, saved, identityChanged, identity, currentAccountId, currentRevision, enablesWithoutModels, oauthProxyChange } = form;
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
  return finish(input, id, revision, configured.discoveryPending === true);
}

function prepareOrdinary(input: Submission) {
  const { draft, selectedSite, modes, apiKeyMode, managed, keys, currentAccountId, identityChanged, accessToken, proxyUrl } = input.form;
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
  const checkCredential = (result: unknown) => credentialResult(result, input.requireUserId);
  const explainRefusal = (error: unknown): never => {
    if (apiKeyMode || !(error instanceof ApiError) || !isRecord(error.payload)) throw error;
    const payload = error.payload;
    if (typeof payload.code === "string" && payload.code in SITE_REFUSALS) checkCredential(payload);
    if (isRecord(payload.error) && isRecord(payload.error.data)) checkCredential({ code: payload.error.data.reason });
    throw error;
  };
  return { ...input, credential, login, checkCredential, explainRefusal };
}
type OrdinarySubmission = ReturnType<typeof prepareOrdinary>;

async function addManualModels({ form, options }: SaveRequest, id: number) {
  if (form.manualModels.length) commandResult(await api.addAccountAvailableModels(id, form.manualModels, options));
}

async function editConnection(input: OrdinarySubmission, currentAccountId: number) {
  const { form, options, credential, credentialSignature, draftSignature, snapshot, setSaved, explainRefusal } = input;
  const { draft, saved, identity, identityChanged, currentRevision, enablesWithoutModels } = form;
  const identityCommit = identityChanged
    ? await api.changeAccountIdentity(
        currentAccountId,
        {
          ...credential,
          expectedRevision: requireIdentityRevision(currentRevision),
          operationKey: input.operationKey,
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
  const updated = await saveCredentials(input, {
    id: currentAccountId, revision, credentialsChanged, identityCommitted: Boolean(identityCommit), discoveryPending,
  });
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
  await addManualModels(input, currentAccountId);
  setSaved({ ...progress, signature: snapshot });
  return finish(
    input,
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

type AccountEdit = {
  id: number;
  revision: number;
  credentialsChanged: boolean;
  identityCommitted: boolean;
  discoveryPending: boolean;
};

async function saveCredentials(input: OrdinarySubmission, edit: AccountEdit): Promise<Record<string, unknown>> {
  const { options, credential, metadata, draftSignature, checkCredential, explainRefusal, login } = input;
  const { draft, accessToken, value, saved, apiKeyMode, proxyChange, skipModelFetch } = input.form;
  const { id, revision, credentialsChanged, identityCommitted } = edit;
  // 普通保存接口不接受平台用户 ID，改了它要连同凭据一起重新绑定。
  const rebindsUserId =
    draft.mode === "session" &&
    credentialsChanged &&
    draft.platformUserId !== "" &&
    draft.platformUserId !== String(value?.platformUserId ?? "");
  if (rebindsUserId) return rebindSession(input, edit);
  if (draft.mode === "password" && credentialsChanged) {
    return checkCredential(await api.loginManagementAccount(
      { accountId: id, ...login, ...metadata, expectedIdentityRevision: revision, proxyUrl: proxyChange },
      options,
    ));
  }
  if (saved?.draftSignature === draftSignature && !identityCommitted) return { identityRevision: revision };

  // 更换 API Key 前先验证，没通过不覆盖原有可用 Key；没有模型列表接口的站点可以跳过。
  if (apiKeyMode && accessToken && credentialsChanged && !skipModelFetch) {
    checkCredential(await api.verifyAccount({ ...credential, accountId: id, proxyUrl: proxyChange }, options));
  }
  const refresh = !apiKeyMode && draft.refreshToken && (credentialsChanged || identityCommitted);
  return commandResult(await api.updateManagementAccount(id, {
    ...metadata,
    expectedIdentityRevision: revision,
    ...(proxyChange === undefined ? {} : { proxyUrl: proxyChange }),
    ...(accessToken && credentialsChanged ? apiKeyMode ? { apiToken: accessToken } : { accessToken } : {}),
    ...(refresh ? { refreshToken: draft.refreshToken, tokenExpiresAt: Number(draft.tokenExpiresAt) || undefined } : {}),
  }, options).catch(explainRefusal));
}

async function rebindSession(input: OrdinarySubmission, edit: AccountEdit) {
  const { form, metadata, options, setSaved, explainRefusal } = input;
  const { draft, saved, accessToken, proxyChange, identity } = form;
  if (!accessToken) throw new Error("更换平台用户 ID 时，请同时填写新的凭据");

  // 先保存代理等设置，验证新会话时才会用上。只纠正 ID 或凭据时沿用已确认的设置。
  const changes = { ...metadata, ...(proxyChange === undefined ? {} : { proxyUrl: proxyChange }) };
  const settings = JSON.stringify(changes);
  const session = getAuthSession();
  const pending = saved?.pendingSession?.settings === settings ? saved.pendingSession : undefined;
  const receipt = pending?.receipt ??
    commandResult(await api.updateManagementAccount(edit.id, {
      ...changes, expectedIdentityRevision: edit.revision,
    }, options).catch(explainRefusal));
  const revision = requireIdentityRevision(receipt.identityRevision);
  setSaved({
    id: edit.id, revision, identity, signature: "", credentialSignature: saved?.credentialSignature ?? "",
    discoveryPending: edit.discoveryPending, pendingSession: { settings, receipt },
  });
  const rebound = await api.replaceAccountSession(edit.id, {
    accessToken,
    platformUserId: Number(draft.platformUserId),
    status: draft.status === "disabled" ? "disabled" : "active",
    refreshToken: draft.refreshToken || undefined,
    tokenExpiresAt: Number(draft.tokenExpiresAt) || undefined,
    expectedIdentityRevision: revision,
  }, options).catch((error) => {
    // 换绑失败也要让列表看到已保存的设置，后续仅重试换绑时不用再刷新。
    if (!pending) invalidateDomains(["accounts", "sites", "models", "routes"], session);
    return explainRefusal(error);
  });
  return { ...receipt, identityRevision: rebound.identityRevision, initialization: rebound.initialization };
}

async function createConnection(input: OrdinarySubmission) {
  const { form, options, metadata, credential, modelKeyCreation, login, checkCredential, explainRefusal, setSaved } = input;
  const { draft, accessToken, managed, apiKeyMode, skipModelFetch, identity } = form;
  const { credentialSignature, draftSignature, snapshot } = input;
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
  if (form.batch) return createBatch(input, create);
  const result = checkCredential(draft.mode === "password"
    ? await api.loginManagementAccount({ ...login, ...metadata }, options)
    : await create(accessToken).catch(explainRefusal));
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
  await addManualModels(input, configured.id);
  setSaved({ ...configured, signature: snapshot });
  return result;
}

async function createBatch(
  input: OrdinarySubmission,
  create: (key: string, label?: string) => ReturnType<typeof api.createAccount>,
) {
  const { options, submittedName, keepKeys } = input;
  const { keys } = input.form;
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
  const created = items.filter(item => item.status === "created");
  // 只保留确定失败和未提交的 Key，写入结果未知时先由用户核对。
  keepKeys(items.flatMap(item =>
    item.status === "failed" && typeof item.index === "number" ? (keys[item.index] ?? []) : [],
  ).join("\n"));
  for (const item of created) {
    if (typeof item.id !== "number") continue;
    try {
      await addManualModels(input, item.id);
    } catch (error) {
      if (options.signal?.aborted) throw error;
      items.push({ id: item.id, status: "failed", message: error instanceof Error ? error.message : "手工模型添加失败" });
    }
  }
  return { batch: true, items, createdCount: created.length };
}
