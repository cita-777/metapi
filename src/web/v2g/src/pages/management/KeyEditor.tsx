import { isUnconfirmedKeyWrite, resetUsage as resetKeyUsage, useCredentialSession } from "./keyActions";
import { useLayoutEffect, useState, type ReactNode } from "react";
import { Input } from "@/components/ui/controls";
import { Textarea } from "@/components/ui/primitives";
import {
  ConfirmButton,
  Editor,
  Field,
  FieldAction,
  FormSection,
  SHORT_TRIGGER,
  ShortInput,
} from "@/components/shared/ManagementUi";
import { CopyButton } from "@/components/shared/CopyButton";
import { DateTimePicker } from "@/components/shared/DateTimeRange";
import { inTurn } from "@/components/shared/inTurn";
import { LampMeter } from "@/components/shared/Lamps";
import { TagPicker } from "@/components/shared/TagPicker";
import { Combobox } from "@/components/ui/combobox";
import { useDomainResource } from "@/app/domainResources";
import { useI18n } from "@/i18n";
import { formatDateTimeInputValue } from "../../../../dateTime";
import {
  formatDateTimeLocal,
  formatDateTimeMinuteLocal,
  formatInteger,
  formatRelativeTime,
  formatUsd,
} from "../../../../domain/displayFormat";
import { generateDownstreamSkKey } from "../../../../domain/generateDownstreamSkKey";
import type { KeyUsageTarget } from "./KeyUsage";
import { CONFIRM_KEY_NAME, maskedKey } from "./KeyCard";
import { KeyRouting } from "./KeyRouting";
import { KeyStats } from "./KeyStats";
import { ModelScope } from "./ModelScope";
import {
  api,
  useResourceAction,
  type ManagementDownstreamKey,
} from "./resourceQueries";

/** 放在折叠分组里，展开后才读取模型列表。 */
function KeyModelScope({
  values,
  onChange,
}: {
  values: string[];
  onChange: (values: string[]) => void;
}) {
  const models = useDomainResource(["models"], (signal) =>
    api.getModelsMarketplace({ scope: "known" }, { signal }),
  );
  return (
    <ModelScope
      bare
      values={values}
      onChange={onChange}
      placeholder="不限"
      hint="可以输入通配符，例如 gpt-5*"
      available={models.data?.models.map((model) => model.name)}
    />
  );
}

/** 一项上限和已经用掉的。改数字时，灯条跟着变。 */
function LimitField({
  label,
  meter,
  used,
  limit,
  say,
  cure,
  children,
}: {
  label: string;
  /** 灯条的读屏名称。 */
  meter: string;
  /** 新建的密钥还没有用量。 */
  used?: number;
  /** 正在填的上限，留空就是不限。 */
  limit: string;
  say: { used: (amount: number) => string; left: (amount: number) => string };
  /** 用完以后除了调高上限，还能怎么办。 */
  cure?: ReactNode;
  children: ReactNode;
}) {
  const cap = limit === "" ? null : Number(limit);
  const over = used !== undefined && cap !== null && used >= cap;
  return (
    <Field
      inline
      label={label}
      hint={
        used === undefined || (cap === null && used === 0) ? undefined : (
          <div className="grid gap-2">
            {cap !== null && <LampMeter value={over ? 1 : used / cap} label={meter} className="mt-1.5" />}
            <p className="flex min-h-5 flex-wrap items-center justify-between gap-x-3 gap-y-1 wrap-anywhere tabular-nums">
              <span>{say.used(used)}</span>
              {over ? (
                <span className="flex items-center gap-3">
                  <span className="font-semibold text-[var(--cb-down)]">已用完</span>
                  {cure}
                </span>
              ) : (
                cap !== null && <span>{say.left(cap - used)}</span>
              )}
            </p>
          </div>
        )
      }
    >
      {children}
    </Field>
  );
}

const COST = {
  used: (amount: number) => `已用 ${formatUsd(amount)}`,
  left: (amount: number) => `还剩 ${formatUsd(amount)}`,
};
const REQUESTS = {
  used: (amount: number) => `已用 ${formatInteger(amount)} 次`,
  left: (amount: number) => `还剩 ${formatInteger(amount)} 次`,
};

/** 填的是本地时间，换成 ISO 才能算还有多久。 */
const toIso = (local: string) => (local ? new Date(local).toISOString() : null);

export function KeyEditor({
  value,
  live = value,
  defaultName,
  groups = [],
  tags = [],
  readKey,
  onUsage,
  onClose,
  onKeySaved,
}: {
  value?: ManagementDownstreamKey;
  /** 列表里最新的这一条，用量从这里读。value 停在打开时的样子。 */
  live?: ManagementDownstreamKey;
  /** 第一把密钥默认填好名称，直接可点创建。 */
  defaultName?: string;
  /** 其他密钥用过的分组和标签。 */
  groups?: readonly string[];
  tags?: readonly string[];
  /** 读取完整的密钥，用来复制。 */
  readKey?: () => Promise<string>;
  /** 浏览器不让写剪贴板时带上完整的密钥，显示出来手动复制。 */
  onUsage?: (apiKey: string) => void;
  onClose: () => void;
  /** 新建或替换密钥后，页面据此显示完整密钥和 API 地址。 */
  onKeySaved: (target: KeyUsageTarget) => void;
}) {
  const { language } = useI18n();
  const [savedExpiry] = useState(() =>
    value?.expiresAt
      ? formatDateTimeInputValue(new Date(value.expiresAt))
      : "",
  );
  // 自动生成的初值也只留在当前编辑器里，交给 Editor 比较的快照只含改动标记。
  const [initialKey, setInitialKey] = useState(() => value ? "" : generateDownstreamSkKey("sk-"));
  const [key, setKey] = useState(initialKey);
  const [unconfirmed, setUnconfirmed] = useState(false);
  const [draft, setDraft] = useState({
    name: value?.name ?? defaultName ?? "",
    description: value?.description ?? "",
    groupName: value?.groupName ?? "",
    tags: value?.tags ?? [],
    expiresAt: savedExpiry,
    maxCost: value?.maxCost === null || !value ? "" : String(value.maxCost),
    maxRequests:
      value?.maxRequests === null || !value ? "" : String(value.maxRequests),
    supportedModels: value?.supportedModels ?? [],
    allowedRouteIds: value?.allowedRouteIds ?? [],
    siteWeightMultipliers: value?.siteWeightMultipliers ?? {},
    excludedSiteIds: value?.excludedSiteIds ?? [],
    excludedCredentialRefs: value?.excludedCredentialRefs ?? [],
  });
  const action = useResourceAction();
  const reset = useResourceAction({ floating: true });
  const current = useCredentialSession(onClose);
  useLayoutEffect(() => {
    if (!current || unconfirmed) {
      setKey("");
      setInitialKey("");
    }
  }, [current, unconfirmed]);
  const title = value ? "编辑下游密钥" : "创建下游密钥";
  if (unconfirmed) return <Editor title={title} onClose={onClose} error={action.error} />;
  const newKey = key.trim();
  const keyChanged = key !== initialKey;
  const patch = (change: Partial<typeof draft>) =>
    setDraft((previous) => ({ ...previous, ...change }));
  const expiry = toIso(draft.expiresAt);
  const expired = expiry !== null && Date.parse(expiry) <= Date.now();
  const multiplied = Object.keys(draft.siteWeightMultipliers).length;
  /** 用完了又不想调高上限时，从零重新算。 */
  const resetUsage = live && (
    <ConfirmButton
      size="xs"
      variant="secondary"
      disabled={reset.busy}
      title={
        <>
          重置 <span translate="no" className={CONFIRM_KEY_NAME}>{live.name}</span> 的用量？
        </>
      }
      description="已用额度和请求次数归零，历史日志保留。重置后不能恢复。"
      confirmLabel="重置用量"
      onConfirm={() => {
        void reset.run(
          (options) => inTurn(() => resetKeyUsage(live.id, options)),
          ["downstreamKeys"],
          "用量已重置",
        );
      }}
    >
      重置用量
    </ConfirmButton>
  );
  return (
    <Editor
      title={title}
      name={
        value && {
          label: "密钥名称",
          value: draft.name,
          onChange: (name) => patch({ name }),
          placeholder: "例如 Claude Code",
          required: true,
        }
      }
      description={
        value && (
          <span className="flex h-6 items-center gap-1">
            <span translate="no" className="shrink-0 font-mono text-xs tracking-wide">
              {maskedKey(value)}
            </span>
            {readKey && (
              <CopyButton
                title="复制密钥"
                aria-label={`复制密钥 ${value.name}`}
                value={readKey}
                blocked={onUsage}
                className="size-7"
              />
            )}
            {live?.lastUsedAt && (
              <span
                title={`最近使用 ${formatDateTimeLocal(live.lastUsedAt)}`}
                className="ml-1.5 min-w-0 truncate text-xs"
              >
                {`${formatRelativeTime(live.lastUsedAt, language)}用过`}
              </span>
            )}
            {live && !live.enabled && <span className="ml-1.5 shrink-0 text-xs font-semibold">已停用</span>}
          </span>
        )
      }
      onClose={onClose}
      saving={action.busy}
      saveLabel={value ? undefined : "创建密钥"}
      savingLabel={value ? undefined : "正在创建…"}
      error={action.error}
      draft={current ? { ...draft, keyChanged } : undefined}
      onSave={() => {
        if (!current) return;
        void action
          .run(
            async (options) => {
              const payload = {
                ...draft,
                key: newKey || undefined,
                description: draft.description || null,
                groupName: draft.groupName || null,
                // 选择器只精确到分钟，没改动时保留原值。
                expiresAt:
                  draft.expiresAt === savedExpiry
                    ? (value?.expiresAt ?? null)
                    : toIso(draft.expiresAt),
                maxCost: draft.maxCost === "" ? null : Number(draft.maxCost),
                maxRequests:
                  draft.maxRequests === "" ? null : Number(draft.maxRequests),
              };
              try {
                return value
                  ? await api.downstreamKeys.edit(value.id, payload, options)
                  : await api.downstreamKeys.create({ ...payload, key: newKey }, options);
              } catch (error) {
                if (!options.signal?.aborted && isUnconfirmedKeyWrite(error)) setUnconfirmed(true);
                throw error;
              }
            },
            ["downstreamKeys", "routes"],
            // 有新密钥时由对话框显示结果，不再重复提示。
            newKey ? "" : "密钥已保存",
          )
          .then((result) => {
            if (!result) return;
            onClose();
            if (newKey)
              onKeySaved({
                name: draft.name.trim(),
                apiKey: newKey,
                title: value ? "密钥已替换" : "密钥已创建",
              });
          });
      }}
    >
      {value ? (
        <KeyStats id={value.id} />
      ) : (
        <Field label="密钥名称">
          <Input
            required
            autoFocus
            placeholder="例如 Claude Code"
            value={draft.name}
            onChange={(event) => patch({ name: event.target.value })}
          />
        </Field>
      )}
      <div className="grid gap-4">
        <LimitField
          label="额度上限"
          meter="额度使用率"
          used={live?.usedCost}
          limit={draft.maxCost}
          say={COST}
          cure={resetUsage}
        >
          <ShortInput
            type="number"
            min={0}
            step="0.01"
            before="$"
            placeholder="不限"
            value={draft.maxCost}
            onChange={(event) => patch({ maxCost: event.target.value })}
          />
        </LimitField>
        <LimitField
          label="请求次数上限"
          meter="请求次数使用率"
          used={live?.usedRequests}
          limit={draft.maxRequests}
          say={REQUESTS}
          cure={resetUsage}
        >
          <ShortInput
            type="number"
            min={0}
            step="1"
            placeholder="不限"
            value={draft.maxRequests}
            onChange={(event) => patch({ maxRequests: event.target.value })}
          />
        </LimitField>
        <Field
          inline
          group
          label="到期时间"
          hint={
            expiry &&
            (expired ? (
              <span className="font-semibold text-[var(--cb-down)]">已过期</span>
            ) : (
              `${formatRelativeTime(expiry, language)}到期`
            ))
          }
        >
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
      </div>
      <FormSection
        title="允许使用的模型"
        plain="不限"
        summary={draft.supportedModels.map((model) => <span key={model} translate="no">{model}</span>)}
      >
        <KeyModelScope
          values={draft.supportedModels}
          onChange={(supportedModels) => patch({ supportedModels })}
        />
      </FormSection>
      <FormSection
        title="路由与站点"
        plain="不限"
        summary={[
          draft.allowedRouteIds.length > 0 && `${draft.allowedRouteIds.length} 条路由`,
          draft.excludedSiteIds.length > 0 && `排除 ${draft.excludedSiteIds.length} 个站点`,
          draft.excludedCredentialRefs.length > 0 && `排除 ${draft.excludedCredentialRefs.length} 个凭据`,
          multiplied > 0 && `${multiplied} 个站点调了权重`,
        ]}
      >
        <KeyRouting value={draft} onChange={patch} />
      </FormSection>
      <FormSection
        title="分组、标签和备注"
        summary={[
          draft.groupName && <span translate="no">{draft.groupName}</span>,
          ...draft.tags.map((tag) => <span key={tag} translate="no">{tag}</span>),
          draft.description && "有备注",
        ]}
      >
        <Field label="分组">
          {groups.length > 0 ? (
            <Combobox
              aria-label="分组"
              translateLabels={false}
              customHint="使用输入的名称"
              placeholder="不分组"
              options={[...new Set([...groups, draft.groupName].filter(Boolean))].map((name) => ({ value: name, label: name }))}
              value={draft.groupName}
              onValueChange={(groupName) => patch({ groupName })}
            />
          ) : (
            <Input
              placeholder="不分组"
              value={draft.groupName}
              onChange={(event) => patch({ groupName: event.target.value })}
            />
          )}
        </Field>
        <Field group label="标签">
          <TagPicker label="标签" placeholder="输入标签" available={tags} values={draft.tags} onChange={(next) => patch({ tags: next })} />
        </Field>
        <Field label="备注">
          <Textarea
            value={draft.description}
            onChange={(event) => patch({ description: event.target.value })}
          />
        </Field>
      </FormSection>
      <FormSection
        title={value ? "替换密钥" : "自定义密钥"}
        plain={value || keyChanged ? undefined : "已自动生成"}
        summary={[keyChanged && newKey && "保存后生效"]}
      >
        <Field
          label={value ? "新的密钥" : "密钥"}
          hint={value ? "替换后旧密钥立即失效" : "需以 sk- 开头"}
          action={
            // 去掉 action 会改变 Field 的结构，清空或输入首字符时会丢失焦点。
            <FieldAction hidden={!value && !!newKey} onClick={() => setKey(generateDownstreamSkKey("sk-"))}>
              生成新密钥
            </FieldAction>
          }
        >
          <Input
            required={!value}
            type="password"
            autoComplete="off"
            spellCheck={false}
            className="font-mono"
            placeholder={value ? "留空则不修改" : undefined}
            value={current ? key : ""}
            onChange={(event) => setKey(event.target.value)}
          />
        </Field>
      </FormSection>
      {value?.createdAt && (
        <p className="text-xs text-(--cb-faint) tabular-nums">{`创建于 ${formatDateTimeMinuteLocal(value.createdAt)}`}</p>
      )}
    </Editor>
  );
}
