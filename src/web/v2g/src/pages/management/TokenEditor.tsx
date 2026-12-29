import { modelKeyRebuildWarning } from "../../../../../shared/siteConnectionModes";
import type { TokenOwner } from "../../../../../shared/keyAdminContracts";
import { isUnconfirmedKeyWrite, useCredentialSession } from "./keyActions";
import { useModelKeyCreation, usesManagementKey } from "../../../../domain/modelKey";
import { ModelKeyLimit } from "./ModelKeyLimit";
import { useLayoutEffect, useRef, useState } from "react";
import { ApiError } from "../../../../api";
import { createUuid } from "../../../../browser";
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
  hasSiteTokens,
  useAccounts,
  useResourceAction,
  type ManagementToken,
} from "./resourceQueries";

const incompleteCoverage = (coverage: Awaited<ReturnType<typeof api.accountTokens.refreshCoverage>>) =>
  coverage.rebuild !== "success" || !coverage.refresh.length || coverage.refresh.some(row => row.status !== "success");

/** 分组由站点定义。读取失败时改为手动填写，不挡住保存。 */
function TokenGroupField({
  accountId,
  expectedIdentityRevision,
  value,
  onChange,
}: {
  accountId?: number;
  expectedIdentityRevision?: number;
  value: string;
  onChange: (group: string) => void;
}) {
  const groups = useDomainResource(
    [],
    (signal) => api.accountTokens.groups({ accountId: accountId!, expectedIdentityRevision: expectedIdentityRevision! }, { signal }),
    { enabled: !!accountId && !!expectedIdentityRevision, resourceKey: `${accountId}:${expectedIdentityRevision}` },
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
  const [receipt, setReceipt] = useState("");
  const [coverageOwner, setCoverageOwner] = useState<TokenOwner>();
  const current = useCredentialSession(onClose);
  useLayoutEffect(() => {
    if (!current || receipt) setDraft(previous => previous.token ? { ...previous, token: "" } : previous);
  }, [current, receipt]);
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
  const modelKeyCreation = useModelKeyCreation(target?.id ?? 0, {
    expectedIdentityRevision: target?.id === value?.accountId ? value?.account.identityRevision : target?.identityRevision,
  });
  const expectedIdentityRevision = target && modelKeyCreation("", "paste").expectedIdentityRevision;
  const createsUpstream = !savedTokenId && draft.mode === "upstream";
  const createsOnPanel = createsUpstream && !managed;
  // 用户手动停用或上游状态未确认的占位，补全后仍由用户在列表里启用。
  const incomplete = value !== undefined && value.valueStatus !== "ready";
  const enables =
    incomplete &&
    value.identityStatus !== "quarantined" &&
    value.source !== "creation_pending" &&
    value.source !== "created_disabled" &&
    (draft.token.trim() !== "" || (coverageOwner !== undefined && coverageOwner.accountId === target?.id));
  const canBeDefault = value?.enabled !== false || enables;
  if (receipt) {
    return (
      <Editor title={value ? "编辑令牌" : "创建令牌"} onClose={onClose} error={action.error || receipt}>
        {coverageOwner && savedTokenId && !value && (
          <Button disabled={action.busy} onClick={() => { action.clearError(); setReceipt(""); }}>继续编辑</Button>
        )}
        {coverageOwner && (
          <Button disabled={action.busy} onClick={() => {
            void action.run(async options => {
              const coverage = await api.accountTokens.refreshCoverage(coverageOwner, options);
              if (incompleteCoverage(coverage)) throw new Error(receipt);
              return { coverage };
            }, ["tokens", "accounts", "models", "routes"], "模型已刷新").then(result => { if (result) onClose(); });
          }}>刷新模型</Button>
        )}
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
      draft={current ? { ...draft, token: Boolean(draft.token) } : undefined}
      onSave={() => {
        void action
          .run(
            async (options) => {
              if (!current) return;
              try {
                if (!target || !expectedIdentityRevision) throw new Error("请选择所属连接");
                if (/[*•]/.test(draft.token)) throw new Error("带星号的令牌不完整，请从站点复制完整令牌");
                const owner = { accountId: target.id, expectedIdentityRevision };
                const settings = {
                  ...owner,
                  name: draft.name.trim() || undefined,
                  isDefault: createsOnPanel && !draft.isDefault ? undefined : canBeDefault && draft.isDefault,
                  modelAllowlist: createsOnPanel && !draft.modelAllowlist.length ? undefined : draft.modelAllowlist,
                };
                const group = managed ? undefined : draft.group.trim() || undefined;
                const token = draft.token.trim();
                if (savedTokenId) {
                  let expectedRevision = committedRevision;
                  const moving = target.id !== committedOwner;
                  if (moving) {
                    if (!token) throw new Error("迁移需要完整令牌");
                    const committed = await api.accountTokens.reassign({
                      id: savedTokenId, accountId: target.id, token, targetIdentityRevision: expectedIdentityRevision,
                      expectedRevision, operationKey: operationKey.current,
                    }, options);
                    setCommittedOwner(target.id);
                    setCommittedRevision(committed.revision);
                    expectedRevision = committed.revision;
                    setCoverageOwner(owner);
                    // 迁移已经写入凭据。后续设置被拒绝时，只重提未完成的部分。
                    setDraft(previous => previous.token === draft.token ? { ...previous, token: "" } : previous);
                  }
                  const edited = await api.accountTokens.edit({
                    ...settings, id: savedTokenId, expectedRevision,
                    group: managed || (moving && !group) ? undefined : group ?? null,
                    token: moving ? undefined : token || undefined,
                    ...(enables ? { enabled: true } : {}),
                  }, options);
                  setCommittedRevision(edited.revision);
                  if (moving || coverageOwner) {
                    const coverage = await api.accountTokens.refreshCoverage(owner, options).catch(() => null);
                    if (!coverage || incompleteCoverage(coverage)) {
                      setCoverageOwner(owner);
                      setReceipt("令牌已保存，模型或路由刷新未完成，请单独刷新模型");
                      return { ...edited, message: "" };
                    }
                  }
                  return edited;
                }
                if (!createsUpstream && !token) throw new Error("请填写完整令牌，或改为在站点上创建");
                const result = createsUpstream
                  ? await api.accountTokens.createUpstream({
                      ...settings, group,
                      ...(managed ? modelKeyCreation(draft.limitUsd) : {
                        unlimitedQuota: draft.unlimitedQuota,
                        remainQuota: draft.unlimitedQuota ? undefined : Number(draft.remainQuota),
                        expiredTime: draft.expiresAt ? Math.trunc(new Date(draft.expiresAt).getTime() / 1000) : undefined,
                        allowIps: draft.allowIps.trim() || undefined,
                        modelLimitsEnabled: Boolean(draft.modelLimits.trim()),
                        modelLimits: draft.modelLimits.trim() || undefined,
                      }),
                      expectedIdentityRevision,
                    }, options)
                  : await api.accountTokens.save({ ...settings, group, token }, options);
                let warning = "";
                if ("local" in result && result.local === "unconfirmed") {
                  warning = result.message ?? (result.synced
                    ? "上游已创建令牌并同步列表，但无法确认对应的本地令牌。请核对列表，勿重复创建。"
                    : "上游已创建，但本地保存未确认。请同步核对，勿重复创建。");
                } else if ("enabled" in result && result.enabled === false) {
                  warning = "上游已创建，但令牌尚不可用，未能启用或设为默认。请同步核对，勿重复创建。";
                } else if (result.coverage && incompleteCoverage(result.coverage)) {
                  setCoverageOwner(owner);
                  if ("revision" in result) {
                    setSavedTokenId(result.id);
                    setCommittedRevision(result.revision);
                    setCommittedOwner(result.accountId);
                  }
                  warning = managed
                    ? result.coverage.rebuild === "failed" ? modelKeyRebuildWarning : "模型 Key 已保存，模型或路由刷新未完成，请单独刷新模型"
                    : "令牌已保存，模型或路由刷新未完成，请单独刷新模型";
                }
                if (warning) setReceipt(warning);
                return { ...result, message: warning ? "" : undefined };
              } catch (error) {
                if (!options.signal?.aborted && isUnconfirmedKeyWrite(error)) {
                  const message = managed && createsUpstream ? "可能已创建，请先到 OpenRouter 核对，勿重复提交" : error.message;
                  setCoverageOwner(undefined);
                  setReceipt(message);
                  throw new ApiError(error.status, message, error.payload);
                }
                throw error;
              }
            },
            ["tokens", "accounts", "models", "routes"],
            savedTokenId ? "令牌已保存" : "令牌已创建",
          )
          .then((result) => {
            if (result && !("message" in result && result.message === "")) onClose();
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
            value={current ? draft.token : ""}
            onChange={(event) => patch({ token: event.target.value })}
          />
        </Field>
      )}
      {!managed && <TokenGroupField
        accountId={target?.id}
        expectedIdentityRevision={expectedIdentityRevision}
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
                value={current ? draft.token : ""}
                onChange={(event) => patch({ token: event.target.value })}
              />
            </Field>
          )}
        </FormSection>
      )}
    </Editor>
  );
}
