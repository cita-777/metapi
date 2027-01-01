import { useModelKeyCreation } from "../../../../domain/modelKey";
import { balanceRefreshWarning } from "../../../../domain/commandResult";
import { toast } from "@/components/ui/toast";
import { ModelKeyLimit } from "./ModelKeyLimit";
import { useCallback, useRef, useState, type ReactNode } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/controls";
import { Textarea } from "@/components/ui/textarea";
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
import type { ApiRequestOptions } from "../../../../api";
import { createUuid } from "../../../../browser";
import { resolveConnectionLabel, siteBeside } from "../../../../domain/connectionLabel";
import { formatUsd } from "../../../../domain/displayFormat";
import { resolveProviderLabel } from "../../../../domain/enumLabels";
import { isRecord } from "../../../../valueHelpers";
import { isNewApiAccessToken } from "../../../../../shared/newApiAccessToken.js";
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
  discoveredModelCount,
  hasSiteTokens,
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
import { ordinarySiteName, siteProvider } from "../../../../domain/siteConnection";
import { initialConnectionDraft, resolveConnectionDraft, type SavedProgress } from "./connectionDraft";
import { saveConnection } from "./connectionSave";

const CREATE_SITE_OPTION = "__create_site__";

const MODE_HINTS: Record<string, string> = {
  apikey: "通常以 sk- 开头，只能调用模型",
  session: "可用操作取决于站点授予的权限",
  password: "登录失效时会自动重新登录",
};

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
  const [draft, setDraft] = useState(() =>
    initialConnectionDraft(value, initialName, sourceMode, initialSiteId, initialProvider),
  );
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

  const form = resolveConnectionDraft({ draft, value, saved, sourceMode, initialName, siteRows, editedModels });
  const {
    apiKeyMode, selectableSites, siteId, selectedSite, availableModes, modes, managed, preset,
    skipModelFetch, manualModels, keys, defaultName, proxyUrl, currentAccountId, currentRevision, identityChanged,
  } = form;
  const modelKeyCreation = useModelKeyCreation(managed ? Number(siteId) : 0);
  const panel = !managed && modes.includes("session");
  const sub2api = selectedSite?.platform === "sub2api";
  const useSystemProxy =
    oauthMode &&
    (draft.useSystemProxy ?? oauthDetail.data?.useSystemProxy === true);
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
  const onAuthorized = useCallback((result: OAuthAuthorizationResult) => {
    setAuthorization(result);
    if (!result.prepared) invalidateDomains(["oauth", "accounts", "sites"]);
  }, []);

  const save = (options: ApiRequestOptions) => saveConnection({
    form, options, authorization, modelKeyCreation, operationKey: operationKey.current,
    setSaved,
    requireUserId: () => setUserIdRequired(true),
    keepKeys: (accessToken) => patch({ accessToken }),
  });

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
  // 换绑只完成设置写入时，凭据尚未保存，离开编辑器仍需提示。
  const connectionSaved = saved && !saved.pendingSession;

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
        value ? undefined : connectionSaved ? "正在读取模型…" : action.notice ? "正在初始化…" : "正在验证并添加…"
      }
      notice={
        connectionSaved && action.busy
          ? "连接已保存，正在读取模型，可以先关闭"
          : connectionSaved && action.error
            ? "连接已保存，再次保存会继续未完成的步骤"
            : action.notice
      }
      error={action.error}
      draft={connectionSaved || (action.notice && !draft.accessToken) ? undefined : { draft, editedModels }}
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
