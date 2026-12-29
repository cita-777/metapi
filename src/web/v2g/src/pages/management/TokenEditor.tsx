import { useModelKeyCreation, usesManagementKey } from "../../../../domain/modelKey";
import { ModelKeyLimit } from "./ModelKeyLimit";
import { useRef, useState } from "react";
import { ApiError } from "../../../../api";
import { createUuid } from "../../../../browser";
import { isRecord } from "../../../../valueHelpers";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/controls";
import { CopyButton } from "@/components/shared/CopyButton";
import {
  Choice,
  Editor,
  EmptyMessage,
  Field,
  FormSection,
  SHORT_TRIGGER,
  ShortInput,
  Toggle,
} from "@/components/shared/ManagementUi";
import { DateTimePicker } from "@/components/shared/DateTimeRange";
import { Monogram } from "@/components/shared/Monogram";
import { useDomainResource } from "@/app/domainResources";
import { useI18n } from "@/i18n";
import { resolveConnectionLabel, siteBeside } from "../../../../domain/connectionLabel";
import { formatDateTimeMinuteLocal } from "../../../../domain/displayFormat";
import { ModelScope } from "./ModelScope";
import { ResourceFeedback } from "./ResourceFeedback";
import {
  api,
  commandResult,
  commandWarnings,
  hasSiteTokens,
  useAccounts,
  useResourceAction,
  type ManagementToken,
} from "./resourceQueries";

/** 分组由站点定义。读取失败时改为手动填写，不挡住保存。 */
function TokenGroupField({
  accountId,
  value,
  onChange,
}: {
  accountId?: number;
  value: string;
  onChange: (group: string) => void;
}) {
  const groups = useDomainResource(
    [],
    async (signal) => {
      const result = commandResult(
        await api.getAccountTokenGroups(accountId!, { signal }),
      );
      return Array.isArray(result.groups)
        ? result.groups.filter(
            (group): group is string => typeof group === "string",
          )
        : [];
    },
    { enabled: accountId !== undefined, resourceKey: accountId },
  );
  if (groups.error)
    return (
      <Field inline label="分组" hint="没有读到分组，请手动填写">
        <ShortInput
          placeholder="站点默认分组"
          value={value}
          onChange={(event) => onChange(event.target.value)}
        />
      </Field>
    );
  return (
    <Field inline label="分组">
      <Choice
        short
        label="分组"
        value={value}
        disabled={!groups.data}
        options={[
          {
            value: "",
            label: groups.loading ? "正在读取分组…" : "站点默认分组",
          },
          ...[...new Set([...(groups.data ?? []), value].filter(Boolean))].map(
            (group) => ({ value: group, label: group, translate: false }),
          ),
        ]}
        onChange={onChange}
      />
    </Field>
  );
}

export function TokenEditor({
  value,
  connId,
  onClose,
  onCreateConnection,
  live = value,
  problem,
  readToken,
}: {
  value?: ManagementToken;
  connId?: string;
  onClose: () => void;
  onCreateConnection?: () => void;
  /** 列表里最新的这一行，开关在列表里拨。 */
  live?: ManagementToken;
  /** 现在不能用的原因。 */
  problem?: string;
  /** 完整的令牌用到时才读。 */
  readToken?: () => Promise<string>;
}) {
  const { t } = useI18n();
  const accounts = useAccounts();
  const action = useResourceAction();
  const [draft, setDraft] = useState({
    accountId: String(value?.accountId ?? connId ?? ""),
    name: value?.name ?? "",
    group: value?.tokenGroup ?? "",
    isDefault: value?.isDefault ?? false,
    modelAllowlist: value?.modelAllowlist ?? [],
    token: "",
    mode: "upstream",
    unlimitedQuota: true,
    remainQuota: "",
    limitUsd: "",
    expiresAt: "",
    allowIps: "",
    modelLimits: "",
  });
  const [committedOwner, setCommittedOwner] = useState(value?.accountId);
  const [committedRevision, setCommittedRevision] = useState(
    value?.revision ?? 0,
  );
  const [savedTokenId, setSavedTokenId] = useState(value?.id);
  const [upstreamCreated, setUpstreamCreated] = useState(false);
  const operationKey = useRef(createUuid());
  const patch = (change: Partial<typeof draft>) => {
    setDraft((previous) => ({ ...previous, ...change }));
    if (change.accountId !== undefined || change.token !== undefined)
      operationKey.current = createUuid();
  };
  const connections = (accounts.data?.accounts ?? []).filter(hasSiteTokens);
  const accountId =
    draft.accountId ||
    (connections.length === 1 ? String(connections[0].id) : "");
  const target = connections.find(
    (account) => String(account.id) === accountId,
  );
  const managed = usesManagementKey(target?.site.platform);
  const modelKeyCreation = useModelKeyCreation(managed ? Number(accountId) : 0, {
    expectedIdentityRevision: target?.identityRevision,
  });
  const createsUpstream = !savedTokenId && draft.mode === "upstream";
  const createsOnPanel = createsUpstream && !managed;
  // 未确认创建的占位可能带有停用选择，补全后仍由用户在列表里启用。
  const incomplete = value !== undefined && value.valueStatus !== "ready";
  const enables =
    incomplete &&
    value.identityStatus !== "quarantined" &&
    value.source !== "creation_pending" &&
    draft.token.trim() !== "";
  const canBeDefault = value?.enabled !== false || enables;
  if (upstreamCreated) {
    return (
      <Editor title="创建令牌" onClose={onClose} error={action.error}>
        {!action.error && <p role="status">上游已创建令牌并同步列表，但无法确认对应的本地令牌。请核对列表，勿重复创建。</p>}
      </Editor>
    );
  }
  if (!value && accounts.data && connections.length === 0) {
    return (
      <Editor title="创建令牌" onClose={onClose}>
        <EmptyMessage
          title="还没有需要令牌的连接"
          action={
            onCreateConnection && (
              <Button onClick={onCreateConnection}>添加连接</Button>
            )
          }
        >
          API Key 和 OAuth 连接不需要令牌，添加后就能用
        </EmptyMessage>
      </Editor>
    );
  }
  const connectionField = (
    <Field label="所属连接">
      <Choice
        label="所属连接"
        placeholder="选择连接"
        value={accountId}
        searchable
        options={connections.map((account) => {
          const { label } = resolveConnectionLabel(account);
          return {
            value: String(account.id),
            label,
            translate: false,
            description: siteBeside(label, account.site.name) || undefined,
          };
        })}
        onChange={(next) => patch({ accountId: next, token: "", group: "", limitUsd: "" })}
      />
    </Field>
  );
  return (
    <Editor
      title={savedTokenId ? "编辑令牌" : "创建令牌"}
      name={
        value && {
          label: "令牌名称",
          value: draft.name,
          onChange: (name) => patch({ name }),
          placeholder: "例如 metapi",
          required: true,
        }
      }
      avatar={
        value && live && (
          <Monogram
            name={value.site.name}
            size={36}
            state={problem ? "warn" : live.enabled ? "on" : "off"}
          />
        )
      }
      description={
        value && live && (
          <span className="flex h-6 items-center gap-1">
            <span translate="no" className="shrink-0 font-mono text-xs tracking-wide">
              {live.tokenMasked}
            </span>
            {readToken && !usesManagementKey(live.site.platform) && live.valueStatus === "ready" && (
              <CopyButton
                title="复制令牌"
                aria-label={`复制令牌 ${value.name}`}
                value={readToken}
                className="size-7"
              />
            )}
            <span translate="no" className="ml-1.5 min-w-0 truncate text-xs">
              {live.site.name}
              <span className="ml-2">{live.account.username || `${t("连接")} #${live.accountId}`}</span>
            </span>
            {live.enabled !== true && !problem && (
              <span className="ml-1.5 shrink-0 text-xs font-semibold">已停用</span>
            )}
          </span>
        )
      }
      onClose={onClose}
      saving={action.busy}
      saveLabel={savedTokenId ? undefined : "创建令牌"}
      savingLabel={savedTokenId ? undefined : "正在创建…"}
      error={action.error}
      draft={draft}
      onSave={() => {
        void action
          .run(
            async (options) => {
              if (!target) throw new Error("请选择所属连接");
              if (/[*•]/.test(draft.token))
                throw new Error("带星号的令牌不完整，请从站点复制完整令牌");
              let expectedRevision = committedRevision;
              if (savedTokenId && target.id !== committedOwner) {
                const committed = await api.reassignAccountToken(
                  savedTokenId,
                  {
                    accountId: target.id,
                    token: draft.token,
                    targetIdentityRevision: target.identityRevision,
                    expectedRevision: committedRevision,
                    operationKey: operationKey.current,
                  },
                  options,
                );
                setCommittedOwner(target.id);
                setCommittedRevision(committed.revision);
                expectedRevision = committed.revision;
              }
              const payload = {
                accountId: target.id,
                name: draft.name,
                group: managed ? undefined : draft.group,
                ...(enables ? { enabled: true } : {}),
                isDefault: createsOnPanel && !draft.isDefault ? undefined : canBeDefault && draft.isDefault,
                modelAllowlist: createsOnPanel && !draft.modelAllowlist.length ? undefined : draft.modelAllowlist,
                ...(draft.token ? { token: draft.token } : {}),
                ...(!savedTokenId && managed
                  ? modelKeyCreation(draft.limitUsd, createsUpstream ? "create" : "paste")
                  : createsUpstream
                  ? {
                      expectedIdentityRevision: target.identityRevision,
                      unlimitedQuota: draft.unlimitedQuota,
                      remainQuota: draft.unlimitedQuota
                        ? undefined
                        : Number(draft.remainQuota),
                      expiredTime: draft.expiresAt
                        ? Math.trunc(new Date(draft.expiresAt).getTime() / 1000)
                        : undefined,
                      allowIps: draft.allowIps,
                      modelLimitsEnabled: Boolean(draft.modelLimits),
                      modelLimits: draft.modelLimits,
                    }
                  : {}),
              };
              if (!savedTokenId && !createsUpstream && !draft.token.trim())
                throw new Error("请填写完整令牌，或改为在站点上创建");
              const result = commandResult(
                savedTokenId
                  ? await api.updateManagementAccountToken(
                      savedTokenId,
                      { ...payload, expectedRevision },
                      options,
                    )
                  : await api.addManagementAccountToken(payload, options).catch((error: unknown) => {
                      if (error instanceof ApiError && isRecord(error.payload)
                        && error.payload.createdViaUpstream === true && error.payload.committed === true) {
                        setUpstreamCreated(true);
                      }
                      throw error;
                    }),
              );
              if (result.createdViaUpstream === true && result.committed === true && result.local === "unconfirmed") {
                setUpstreamCreated(true);
                // 回执留在面板里，不再用相同内容的浮动提示遮住它。
                return { ...result, message: "" };
              }
              if (typeof result.id === "number")
                setSavedTokenId(result.id);
              if (
                typeof result.revision !== "number" ||
                !Number.isSafeInteger(result.revision) ||
                result.revision <= 0
              ) {
                throw new Error(
                  "令牌已保存，但服务器未返回已提交代次，请重新读取令牌",
                );
              }
              setCommittedRevision(result.revision);
              setCommittedOwner(
                typeof result.accountId === "number"
                  ? result.accountId
                  : target.id,
              );
              return result;
            },
            ["tokens", "accounts", "models", "routes"],
            savedTokenId ? "令牌已保存" : "令牌已创建",
          )
          .then((result) => {
            if (result && result.local !== "unconfirmed" && commandWarnings(commandResult(result)).length === 0)
              onClose();
          });
      }}
    >
      <ResourceFeedback
        loading={accounts.loading}
        error={accounts.error}
        retry={() => {
          void accounts.reload();
        }}
      />
      {value && committedOwner !== value.accountId && (
        <p role="status" className="text-sm">
          所属连接已更换，再次保存会继续未完成的步骤
        </p>
      )}
      {problem && (
        <p
          role="status"
          className="rounded-control bg-[var(--cb-warn-soft)] px-4 py-3 text-sm text-[var(--cb-warn)]"
        >
          {problem}
        </p>
      )}
      {!savedTokenId && (
        <>
          {connectionField}
          <Field group label="创建方式">
            <Choice
              tiles
              label="创建方式"
              value={draft.mode}
              options={[
                { value: "upstream", label: "在站点上创建" },
                { value: "manual", label: "填写已有令牌" },
              ]}
              onChange={(mode) => patch({ mode, token: "" })}
            />
          </Field>
        </>
      )}
      {!value && (
        <Field label="令牌名称">
          <Input
            required={!managed}
            placeholder={managed ? "metapi" : "例如 metapi"}
            value={draft.name}
            onChange={(event) => patch({ name: event.target.value })}
          />
        </Field>
      )}
      {(savedTokenId ? incomplete : !createsUpstream) && (
        <Field label="完整令牌">
          <Input
            type="password"
            autoComplete="off"
            autoFocus={incomplete}
            placeholder={incomplete ? "填写后才能启用" : undefined}
            value={draft.token}
            onChange={(event) => patch({ token: event.target.value })}
          />
        </Field>
      )}
      {!managed && <TokenGroupField
        accountId={target?.id}
        value={draft.group}
        onChange={(group) => patch({ group })}
      />}
      <Toggle
        label="设为默认令牌"
        hint="通道没有指定令牌时使用"
        checked={canBeDefault && draft.isDefault}
        disabled={!canBeDefault}
        onChange={(isDefault) => patch({ isDefault })}
      />
      {createsUpstream && managed && <ModelKeyLimit value={draft.limitUsd} onChange={(limitUsd) => patch({ limitUsd })} />}
      {createsUpstream && !managed && (
        <FormSection
          title="额度与限制"
          plain="不限"
          summary={[
            !draft.unlimitedQuota && (draft.remainQuota ? `额度 ${draft.remainQuota}` : "限制额度"),
            draft.expiresAt && `${formatDateTimeMinuteLocal(new Date(draft.expiresAt).toISOString())} 到期`,
            draft.allowIps.trim() && "IP 白名单",
            draft.modelLimits.trim() && "限制模型",
          ]}
        >
          <Toggle
            label="不限额度"
            checked={draft.unlimitedQuota}
            onChange={(unlimitedQuota) => patch({ unlimitedQuota })}
          />
          {!draft.unlimitedQuota && (
            <Field
              inline
              label="令牌额度"
              hint="按站点的额度单位填写，New API 默认 500000 等于 1 美元"
            >
              <ShortInput
                required
                type="number"
                min={1}
                value={draft.remainQuota}
                onChange={(event) => patch({ remainQuota: event.target.value })}
              />
            </Field>
          )}
          <Field inline group label="到期时间">
            <DateTimePicker
              label="到期时间"
              emptyLabel="永不过期"
              precision="datetime"
              align="end"
              className={SHORT_TRIGGER}
              value={draft.expiresAt}
              onChange={(expiresAt) => patch({ expiresAt })}
            />
          </Field>
          <Field label="IP 白名单">
            <Input
              placeholder="不限，多个用英文逗号分隔"
              value={draft.allowIps}
              onChange={(event) => patch({ allowIps: event.target.value })}
            />
          </Field>
          <Field label="站点模型限制">
            <Input
              placeholder="不限，多个用英文逗号分隔"
              value={draft.modelLimits}
              onChange={(event) => patch({ modelLimits: event.target.value })}
            />
          </Field>
        </FormSection>
      )}
      <FormSection
        title="模型权限"
        plain="不限"
        summary={draft.modelAllowlist.map((model) => <span key={model} translate="no">{model}</span>)}
      >
        <ModelScope
          bare
          values={draft.modelAllowlist}
          onChange={(modelAllowlist) => patch({ modelAllowlist })}
          placeholder="不限"
          hint="填写站点上的模型名，不支持通配符"
        />
      </FormSection>
      {savedTokenId !== undefined && (
        <FormSection
          title={incomplete ? "更换所属连接" : "更换令牌或所属连接"}
          summary={[
            target && target.id !== committedOwner && (
              <span translate="no">{resolveConnectionLabel(target).label}</span>
            ),
            !incomplete && draft.token.trim() && "保存后更换",
          ]}
        >
          {connectionField}
          {target && target.id !== committedOwner && (
            <p className="text-sm">
              请填写这个连接的完整令牌；原来的通道会停用，重新验证后恢复
            </p>
          )}
          {!incomplete && (
            <Field label="新的令牌">
              <Input
                type="password"
                autoComplete="off"
                placeholder={
                  target?.id === committedOwner ? "留空则不修改" : undefined
                }
                value={draft.token}
                onChange={(event) => patch({ token: event.target.value })}
              />
            </Field>
          )}
        </FormSection>
      )}
    </Editor>
  );
}
