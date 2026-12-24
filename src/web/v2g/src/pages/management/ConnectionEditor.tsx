import { resolveProviderLabel } from '../../../../domain/enumLabels';
import { useCallback, useRef, useState } from "react";
import { Input } from "@/components/ui/controls";
import { Textarea } from "@/components/ui/primitives";
import { Button } from "@/components/ui/button";
import {
  Choice,
  Editor,
  Field,
  Toggle,
} from "@/components/shared/ManagementUi";
import { invalidateDomains, useDomainResource } from "@/app/domainResources";
import { ModelScope } from "./ModelScope";
import {
  OAuthAuthorization,
  type OAuthAuthorizationResult,
} from "./OAuthAuthorization";
import { ResourceFeedback } from "./ResourceFeedback";
import {
  api,
  commandResult,
  commandWarnings,
  savedResourceId,
  useResourceAction,
  useSites,
  type ManagementAccount,
} from "./resourceQueries";

function requireIdentityRevision(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value <= 0)
    throw new Error("服务器未返回已提交的身份代次，请重新读取连接");
  return value;
}

export function ConnectionEditor({
  value,
  oauth = false,
  siteId,
  onClose,
}: {
  value?: ManagementAccount;
  oauth?: boolean;
  siteId?: string;
  onClose: () => void;
}) {
  const sites = useSites();
  const providers = useDomainResource(["oauth"], (signal) =>
    api.getOAuthProviders({ signal }),
  );
  const [draft, setDraft] = useState({
    name: value?.displayName ?? "",
    note: value?.note ?? "",
    isPinned: value?.isPinned ?? false,
    sortOrder: value?.sortOrder ?? 0,
    unitCost: value?.unitCost == null ? "" : String(value.unitCost),
    siteId: String(value?.siteId ?? siteId ?? ""),
    mode: value?.oauthProvider
      ? "oauth"
      : (value?.credentialMode ?? (oauth ? "oauth" : "apikey")),
    provider: value?.oauthProvider ?? "",
    projectId: "",
    accessToken: "",
    platformUserId: value?.platformUserId ? String(value.platformUserId) : "",
    proxyUrl: "",
    username: value?.username ?? "",
    password: "",
    refreshToken: "",
    tokenExpiresAt: "",
    // 保留 expired，直到用户操作开关；即使关掉再打开，重试时也要明确提交 active。
    status:
      value?.status === "active" || value?.status === "expired"
        ? value.status
        : "disabled",
    checkin: value?.checkinEnabled ?? false,
  });
  const [manualModels, setManualModels] = useState<string[]>([]);
  const [authorization, setAuthorization] =
    useState<OAuthAuthorizationResult | null>(null);
  const [verified, setVerified] = useState("");
  const [saved, setSaved] = useState<{
    id: number;
    signature: string;
    revision?: number;
    identity: string;
    credentialSignature: string;
    draftSignature?: string;
    authorizationState?: string;
    proxySignature?: string;
    result?: Record<string, unknown>;
  } | null>(null);
  const action = useResourceAction();
  const verification = useResourceAction();
  const operationKey = useRef(crypto.randomUUID());
  const signature = JSON.stringify([
    draft.siteId,
    draft.mode,
    draft.provider,
    draft.accessToken,
    draft.platformUserId,
    draft.proxyUrl,
  ]);
  const currentSignature = useRef(signature);
  currentSignature.current = signature;
  const sourceMode = value?.oauthProvider ? "oauth" : value?.credentialMode;
  const identity = JSON.stringify([
    Number(draft.siteId),
    draft.mode === "password" ? "session" : draft.mode,
    draft.provider,
  ]);
  const credentialSignature = JSON.stringify([
    draft.accessToken,
    draft.platformUserId,
    draft.refreshToken,
    draft.tokenExpiresAt,
    ...(draft.mode === "password" ? [draft.username, draft.password] : []),
  ]);
  const identityChanged = Boolean(
    (saved?.id ?? value?.id) &&
    identity !==
      (saved?.identity ??
        JSON.stringify([
          value?.siteId,
          sourceMode,
          value?.oauthProvider ?? "",
        ])),
  );
  const currentAccountId = saved?.id ?? value?.id;
  const currentRevision = saved?.revision ?? value?.identityRevision;
  const patch = (change: Partial<typeof draft>) => {
    setDraft((previous) => ({ ...previous, ...change }));
  };
  const changeTarget = (change: Partial<typeof draft>) => {
    patch({
      ...change,
      accessToken: "",
      password: "",
      platformUserId: "",
      refreshToken: "",
    });
    setAuthorization(null);
    setVerified("");
    operationKey.current = crypto.randomUUID();
  };
  const onAuthorized = useCallback((result: OAuthAuthorizationResult) => {
    setAuthorization(result);
    if (!result.prepared) invalidateDomains(["oauth", "accounts", "sites"]);
  }, []);
  const provider = providers.data?.providers.find(
    (entry) => entry.provider === draft.provider,
  );
  const selectedSite = sites.data?.find(
    (site) => String(site.id) === draft.siteId,
  );
  return (
    <Editor
      title={value ? "编辑连接" : oauth ? "添加 OAuth 连接" : "添加连接"}
      onClose={onClose}
      saving={action.busy}
      error={action.error}
      onSave={() => {
        void action
          .run(
            async (options) => {
              const snapshot = JSON.stringify({ draft, manualModels });
              if (
                saved?.signature === snapshot &&
                (!authorization ||
                  authorization.state === saved.authorizationState)
              )
                return saved.result ?? { success: true, id: saved.id };
              const draftSignature = JSON.stringify(draft);
              const mode: "apikey" | "session" =
                draft.mode === "apikey" ? "apikey" : "session";
              const metadata = {
                displayName: draft.name,
                note: draft.note,
                isPinned: draft.isPinned,
                sortOrder: draft.sortOrder,
                unitCost: draft.unitCost === "" ? null : Number(draft.unitCost),
                ...(draft.status === "expired" ? {} : { status: draft.status }),
                checkinEnabled:
                  draft.checkin && mode === "session" && draft.mode !== "oauth",
              };
              const existingId = saved?.id ?? value?.id;
              if (!draft.name.trim()) throw new Error("请填写连接名称");
              if (draft.mode === "oauth") {
                if (identityChanged && !authorization?.prepared)
                  throw new Error("请先完成目标 OAuth 授权");
                if (!existingId && !authorization)
                  throw new Error("请先完成 OAuth 授权");
                const newAuthorization = Boolean(
                  authorization &&
                  authorization.state !== saved?.authorizationState,
                );
                const committed =
                  authorization?.prepared && newAuthorization
                    ? await api.commitOAuthIdentity(
                        authorization.state,
                        options,
                      )
                    : undefined;
                const id = existingId ?? authorization?.accountId;
                if (!id) throw new Error("OAuth 未返回连接 ID");
                if (authorization && authorization.accountId !== id)
                  throw new Error("授权结果与当前连接不一致，请重新授权");
                const revision = requireIdentityRevision(
                  committed?.revision ??
                    (newAuthorization
                      ? authorization?.identityRevision
                      : (saved?.revision ?? value?.identityRevision)),
                );
                const committedState = {
                  id,
                  signature: "",
                  revision,
                  identity,
                  credentialSignature,
                  authorizationState:
                    authorization?.state ?? saved?.authorizationState,
                };
                setSaved(committedState);
                const updated =
                  saved?.draftSignature === draftSignature && !newAuthorization
                    ? { identityRevision: revision }
                    : await api.updateManagementAccount(
                        id,
                        { ...metadata, expectedIdentityRevision: revision },
                        options,
                      );
                const configured = {
                  ...committedState,
                  revision: requireIdentityRevision(
                    commandResult(updated).identityRevision,
                  ),
                  draftSignature,
                };
                setSaved(configured);
                if (
                  draft.proxyUrl &&
                  (saved?.proxySignature !== draft.proxyUrl || newAuthorization)
                )
                  commandResult(
                    await api.updateOAuthConnectionProxy(
                      id,
                      {
                        proxyUrl:
                          draft.proxyUrl === "clear" ? null : draft.proxyUrl,
                      },
                      options,
                    ),
                  );
                setSaved({
                  ...configured,
                  signature: snapshot,
                  proxySignature: draft.proxyUrl,
                });
                return { success: true, id };
              }
              if (!selectedSite) throw new Error("请选择所属站点");
              const credential = {
                siteId: selectedSite.id,
                credentialMode: mode,
                accessToken: draft.accessToken,
                platformUserId: draft.platformUserId
                  ? Number(draft.platformUserId)
                  : undefined,
                proxyUrl: draft.proxyUrl || undefined,
              };
              const identityCommit =
                identityChanged && existingId
                  ? await api.changeAccountIdentity(
                      existingId,
                      {
                        ...credential,
                        expectedRevision: requireIdentityRevision(
                          saved?.revision ?? value?.identityRevision,
                        ),
                        operationKey: operationKey.current,
                      },
                      options,
                    )
                  : undefined;
              if (identityCommit)
                setSaved({
                  id: identityCommit.resourceId,
                  signature: "",
                  revision: identityCommit.revision,
                  identity,
                  credentialSignature: draft.refreshToken
                    ? ""
                    : credentialSignature,
                });
              if (existingId) {
                const credentialsChanged =
                  credentialSignature !== saved?.credentialSignature &&
                  !identityCommit;
                const revision = requireIdentityRevision(
                  identityCommit?.revision ??
                    saved?.revision ??
                    value?.identityRevision,
                );
                const loggedIn =
                  draft.mode === "password" && credentialsChanged
                    ? commandResult(
                        await api.loginManagementAccount(
                          {
                            accountId: existingId,
                            siteId: selectedSite.id,
                            username: draft.username,
                            password: draft.password,
                            proxyUrl: draft.proxyUrl || undefined,
                            ...metadata,
                          },
                          options,
                        ),
                      )
                    : undefined;
                const updated = loggedIn
                  ? {
                      identityRevision: requireIdentityRevision(
                        commandResult(loggedIn.account).identityRevision,
                      ),
                    }
                  : saved?.draftSignature === draftSignature && !identityCommit
                    ? { identityRevision: revision }
                    : await api.updateManagementAccount(
                        existingId,
                        {
                          ...metadata,
                          expectedIdentityRevision: revision,
                          ...(draft.proxyUrl
                            ? {
                                proxyUrl:
                                  draft.proxyUrl === "clear"
                                    ? null
                                    : draft.proxyUrl,
                              }
                            : {}),
                          ...(draft.accessToken && credentialsChanged
                            ? mode === "apikey"
                              ? { apiToken: draft.accessToken }
                              : {
                                  accessToken: draft.accessToken,
                                }
                            : {}),
                          ...(mode === "session" &&
                          draft.refreshToken &&
                          (credentialsChanged || identityCommit)
                            ? {
                                refreshToken: draft.refreshToken,
                                tokenExpiresAt:
                                  draft.tokenExpiresAt || undefined,
                              }
                            : {}),
                        },
                        options,
                      );
                const updatedRevision = requireIdentityRevision(
                  commandResult(updated).identityRevision,
                );
                const remainingResult =
                  !credentialsChanged && !identityCommit
                    ? saved?.result
                    : undefined;
                setSaved({
                  id: existingId,
                  signature: "",
                  revision: updatedRevision,
                  identity,
                  credentialSignature,
                  draftSignature,
                  result: remainingResult,
                });
                if (manualModels.length)
                  commandResult(
                    await api.addAccountAvailableModels(
                      existingId,
                      manualModels,
                      options,
                    ),
                  );
                setSaved({
                  id: existingId,
                  signature: snapshot,
                  revision: updatedRevision,
                  identity,
                  credentialSignature,
                  draftSignature,
                  result: remainingResult,
                });
                return {
                  ...remainingResult,
                  success: true,
                  id: existingId,
                  ...(identityChanged
                    ? { message: "身份已更新，模型发现待刷新" }
                    : {}),
                };
              }
              const response =
                draft.mode === "password"
                  ? await api.loginManagementAccount(
                      {
                        siteId: selectedSite.id,
                        username: draft.username,
                        password: draft.password,
                        proxyUrl: draft.proxyUrl || undefined,
                        ...metadata,
                      },
                      options,
                    )
                  : await api.addManagementAccount(
                      {
                        ...credential,
                        ...metadata,
                        username: draft.username || undefined,
                        ...(draft.accessToken.includes("\n") &&
                        mode === "apikey"
                          ? {
                              accessTokens: draft.accessToken
                                .split("\n")
                                .map((token) => token.trim())
                                .filter(Boolean),
                            }
                          : {}),
                        refreshToken: draft.refreshToken || undefined,
                        tokenExpiresAt: draft.tokenExpiresAt || undefined,
                      },
                      options,
                    );
              const result = commandResult(response);
              if (result.batch === true) {
                if (Array.isArray(result.items)) {
                  const tokens = draft.accessToken
                    .split("\n")
                    .map((token) => token.trim())
                    .filter(Boolean);
                  const remaining = result.items.flatMap((item: unknown) => {
                    if (
                      !item ||
                      typeof item !== "object" ||
                      !("status" in item) ||
                      item.status !== "failed" ||
                      !("index" in item) ||
                      typeof item.index !== "number"
                    )
                      return [];
                    return tokens[item.index] ? [tokens[item.index]] : [];
                  });
                  if (remaining.length > 0)
                    patch({ accessToken: remaining.join("\n") });
                }
                return result;
              }
              const id =
                draft.mode === "password"
                  ? savedResourceId(result.account)
                  : savedResourceId(result);
              const created = commandResult(
                draft.mode === "password" ? result.account : result,
              );
              setSaved({
                id,
                signature: "",
                identity,
                credentialSignature,
                draftSignature,
              });
              const revision = requireIdentityRevision(
                created.identityRevision,
              );
              setSaved({
                id,
                signature: "",
                revision,
                identity,
                credentialSignature,
                draftSignature,
                result,
              });
              if (manualModels.length)
                commandResult(
                  await api.addAccountAvailableModels(
                    id,
                    manualModels,
                    options,
                  ),
                );
              setSaved({
                id,
                signature: snapshot,
                revision,
                identity,
                credentialSignature,
                draftSignature,
                result,
              });
              return result;
            },
            ["accounts", "sites", "tokens", "oauth", "models", "routes"],
          )
          .then((result) => {
            if (result && commandWarnings(commandResult(result)).length === 0)
              onClose();
          });
      }}
    >
      <ResourceFeedback
        loading={sites.loading || providers.loading}
        error={sites.error ?? providers.error}
      />
      {saved && action.error && (
        <p role="status" className="text-sm">
          连接 #{saved.id} 已提交；再次保存将继续剩余步骤。
        </p>
      )}
      {!value && authorization && !authorization.prepared && !saved && (
        <p role="status" className="text-sm">
          授权连接已保存为停用状态。保存此表单可完成配置；关闭后仍可在连接列表继续编辑。
        </p>
      )}
      <Field label="连接名称">
        <Input
          required
          value={draft.name}
          onChange={(event) => patch({ name: event.target.value })}
        />
      </Field>
      <Field label="所属站点">
        <Choice
          label="所属站点"
          value={draft.siteId}
          options={(sites.data ?? []).map((site) => ({
            value: String(site.id),
            label: site.name,
            translate: false,
          }))}
          onChange={(target) => changeTarget({ siteId: target })}
        />
      </Field>
      <Field label="连接方式">
        <Choice
          label="连接方式"
          value={draft.mode}
          options={[
            { value: "apikey", label: "API Key" },
            { value: "session", label: "Session / Cookie" },
            ...(!value ? [{ value: "password", label: "用户名密码登录" }] : []),
            { value: "oauth", label: "OAuth" },
          ]}
          onChange={(mode) =>
            changeTarget({
              mode,
              provider: mode === "oauth" ? draft.provider : "",
            })
          }
        />
      </Field>
      {identityChanged && (
        <p className="text-sm">
          身份变更将保留连接
          ID，隔离旧令牌并停用旧通道。需要使用新目标凭据重新验证；失败时原身份保持不变。
        </p>
      )}
      {draft.mode === "oauth" && (
        <>
          <Field label="授权提供商">
            <Choice
              label="授权提供商"
              value={draft.provider}
              options={(providers.data?.providers ?? [])
                .filter((entry) => entry.enabled)
                .map((entry) => ({
                  value: entry.provider,
                  ...resolveProviderLabel(entry.provider, providers.data?.providers),
                }))}
              onChange={(next) => changeTarget({ provider: next })}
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
            key={`${signature}:${draft.projectId}`}
            provider={draft.provider}
            projectId={draft.projectId}
            proxyUrl={draft.proxyUrl}
            identityChange={
              currentAccountId &&
              currentRevision !== undefined &&
              identityChanged
                ? {
                    accountId: currentAccountId,
                    siteId: Number(draft.siteId),
                    expectedRevision: currentRevision,
                  }
                : undefined
            }
            rebindAccountId={
              !identityChanged ? (saved?.id ?? value?.id) : undefined
            }
            onAuthorized={onAuthorized}
          />
        </>
      )}
      {draft.mode !== "oauth" && (
        <>
          {draft.mode === "password" ? (
            <>
              <Field label="用户名">
                <Input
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
          ) : (
            <>
              <Field
                label={draft.mode === "apikey" ? "API Key" : "Session / Cookie"}
                hint={
                  value
                    ? "留空保留；变更站点或方式必须填写新凭据。"
                    : draft.mode === "apikey"
                      ? "支持每行一个 API Key；服务器逐项验证并返回结果。"
                      : "填写目标平台的访问令牌或 Cookie。"
                }
              >
                <Textarea
                  autoComplete="off"
                  value={draft.accessToken}
                  onChange={(event) =>
                    patch({ accessToken: event.target.value })
                  }
                />
              </Field>
              <Field label="平台用户 ID（可选）">
                <Input
                  type="number"
                  min={1}
                  value={draft.platformUserId}
                  onChange={(event) =>
                    patch({ platformUserId: event.target.value })
                  }
                />
              </Field>
              <Button
                type="button"
                variant="secondary"
                disabled={
                  verification.busy || !draft.accessToken || !draft.siteId
                }
                onClick={() => {
                  const requestSignature = signature;
                  void verification.run(
                    async (options) => {
                      const result = commandResult(
                        await api.verifyToken(
                          {
                            siteId: Number(draft.siteId),
                            accessToken: draft.accessToken,
                            credentialMode:
                              draft.mode === "apikey" ? "apikey" : "session",
                            platformUserId: draft.platformUserId
                              ? Number(draft.platformUserId)
                              : undefined,
                            proxyUrl: draft.proxyUrl || undefined,
                          },
                          options,
                        ),
                      );
                      if (currentSignature.current === requestSignature)
                        setVerified(requestSignature);
                      return result;
                    },
                    [],
                    "连接验证通过",
                  );
                }}
              >
                {verification.busy ? "验证中…" : "验证连接"}
              </Button>
              {verified === signature && (
                <p role="status" className="text-sm">
                  当前凭据已通过服务器验证。
                </p>
              )}
              <ResourceFeedback error={verification.error} />
            </>
          )}
          {selectedSite?.platform === "sub2api" && draft.mode === "session" && (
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
              <Field label="Token 到期时间戳">
                <Input
                  type="number"
                  value={draft.tokenExpiresAt}
                  onChange={(event) =>
                    patch({ tokenExpiresAt: event.target.value })
                  }
                />
              </Field>
            </>
          )}
          <ModelScope
            label="手工补录模型"
            values={manualModels}
            onChange={setManualModels}
            empty="由服务器发现；可补录未发现的模型"
          />
        </>
      )}
      <Field
        label="代理地址"
        hint={
          value?.hasProxy
            ? "已配置；留空保留，填写 clear 清除。"
            : "留空继承站点或系统代理。"
        }
      >
        <Input
          autoComplete="off"
          value={draft.proxyUrl}
          onChange={(event) => {
            patch({ proxyUrl: event.target.value });
            setAuthorization(null);
          }}
        />
      </Field>
      <Toggle
        label="置顶连接"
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
      <Field label="单位成本（可选）">
        <Input
          type="number"
          min={0}
          step="any"
          value={draft.unitCost}
          onChange={(event) => patch({ unitCost: event.target.value })}
        />
      </Field>
      <Toggle
        label="启用连接"
        checked={draft.status !== "disabled"}
        onChange={(enabled) => patch({ status: enabled ? "active" : "disabled" })}
      />
      {draft.mode !== "apikey" && draft.mode !== "oauth" && (
        <Toggle
          label="自动签到"
          checked={draft.checkin}
          onChange={(checkin) => patch({ checkin })}
        />
      )}
      <Field label="备注">
        <Textarea
          value={draft.note}
          onChange={(event) => patch({ note: event.target.value })}
        />
      </Field>
    </Editor>
  );
}
