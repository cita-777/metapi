import { useState } from "react";
import { Input } from "@/components/ui/controls";
import { Textarea } from "@/components/ui/primitives";
import { Button } from "@/components/ui/button";
import { Editor, Field, FormSection } from "@/components/shared/ManagementUi";
import { DateTimePicker } from "@/components/shared/DateTimeRange";
import { TagPicker } from "@/components/shared/TagPicker";
import { Combobox } from "@/components/ui/combobox";
import { useDomainResource } from "@/app/domainResources";
import { formatDateTimeInputValue } from "../../../../dateTime";
import { generateDownstreamSkKey } from "../../../../domain/generateDownstreamSkKey";
import type { KeyUsageTarget } from "./KeyUsage";
import { KeyRouting } from "./KeyRouting";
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
      values={values}
      onChange={onChange}
      placeholder="不限"
      hint="可以输入通配符，例如 gpt-5*"
      available={models.data?.models.map((model) => model.name)}
    />
  );
}

export function KeyEditor({
  value,
  defaultName,
  groups = [],
  tags = [],
  onClose,
  onKeySaved,
}: {
  value?: ManagementDownstreamKey;
  /** 第一把密钥默认填好名称，直接可点创建。 */
  defaultName?: string;
  /** 其他密钥用过的分组和标签。 */
  groups?: readonly string[];
  tags?: readonly string[];
  onClose: () => void;
  /** 新建或替换密钥后，页面据此显示完整密钥和 API 地址。 */
  onKeySaved: (target: KeyUsageTarget) => void;
}) {
  const [savedExpiry] = useState(() =>
    value?.expiresAt
      ? formatDateTimeInputValue(new Date(value.expiresAt))
      : "",
  );
  const [draft, setDraft] = useState({
    name: value?.name ?? defaultName ?? "",
    key: value ? "" : generateDownstreamSkKey("sk-"),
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
  const newKey = draft.key.trim();
  const patch = (change: Partial<typeof draft>) =>
    setDraft((previous) => ({ ...previous, ...change }));
  return (
    <Editor
      title={value ? "编辑下游密钥" : "创建下游密钥"}
      onClose={onClose}
      saving={action.busy}
      saveLabel={value ? undefined : "创建密钥"}
      savingLabel={value ? undefined : "正在创建…"}
      error={action.error}
      draft={draft}
      onSave={() => {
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
                    : draft.expiresAt
                      ? new Date(draft.expiresAt).toISOString()
                      : null,
                maxCost: draft.maxCost === "" ? null : Number(draft.maxCost),
                maxRequests:
                  draft.maxRequests === "" ? null : Number(draft.maxRequests),
              };
              return value
                ? api.updateManagementDownstreamKey(value.id, payload, options)
                : api.createManagementDownstreamKey(payload, options);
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
      <Field label="密钥名称">
        <Input
          required
          autoFocus={!value}
          placeholder="例如 Claude Code"
          value={draft.name}
          onChange={(event) => patch({ name: event.target.value })}
        />
      </Field>
      <FormSection
        title="使用限制"
        defaultOpen={Boolean(
          value &&
          (value.maxCost !== null ||
            value.maxRequests !== null ||
            value.expiresAt ||
            value.supportedModels.length),
        )}
      >
        <Field label="额度上限（USD）">
          <Input
            type="number"
            min={0}
            step="0.01"
            placeholder="不限"
            value={draft.maxCost}
            onChange={(event) => patch({ maxCost: event.target.value })}
          />
        </Field>
        <Field label="请求次数上限">
          <Input
            type="number"
            min={0}
            step="1"
            placeholder="不限"
            value={draft.maxRequests}
            onChange={(event) => patch({ maxRequests: event.target.value })}
          />
        </Field>
        <div className="grid justify-items-start gap-2 text-sm">
          <span className="font-medium">到期时间</span>
          <DateTimePicker
            label="到期时间"
            emptyLabel="永不过期"
            precision="datetime"
            value={draft.expiresAt}
            onChange={(expiresAt) => patch({ expiresAt })}
          />
        </div>
        <KeyModelScope
          values={draft.supportedModels}
          onChange={(supportedModels) => patch({ supportedModels })}
        />
      </FormSection>
      <FormSection
        title="路由与站点"
        defaultOpen={Boolean(
          value &&
          (value.allowedRouteIds.length ||
            value.excludedSiteIds.length ||
            value.excludedCredentialRefs.length ||
            Object.keys(value.siteWeightMultipliers).length),
        )}
      >
        <KeyRouting value={draft} onChange={patch} />
      </FormSection>
      <FormSection title="高级设置">
        <Field
          label={value ? "替换密钥" : "自定义密钥"}
          hint={value ? "替换后旧密钥立即失效" : "需以 sk- 开头"}
        >
          <Input
            required={!value}
            autoComplete="off"
            spellCheck={false}
            className="font-mono"
            placeholder={value ? "留空则不修改" : undefined}
            value={draft.key}
            onChange={(event) => patch({ key: event.target.value })}
          />
        </Field>
        {value && (
          <Button
            variant="secondary"
            size="sm"
            onClick={() => patch({ key: generateDownstreamSkKey("sk-") })}
          >
            生成新密钥
          </Button>
        )}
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
    </Editor>
  );
}
