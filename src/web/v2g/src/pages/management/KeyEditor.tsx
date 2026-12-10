import { useState } from "react";
import { Input } from "@/components/ui/controls";
import { Textarea } from "@/components/ui/primitives";
import { Button } from "@/components/ui/button";
import { Editor, Field, Toggle } from "@/components/shared/ManagementUi";
import { generateDownstreamSkKey } from "../../../../domain/generateDownstreamSkKey";
import { ModelScope } from "./ModelScope";
import {
  api,
  useResourceAction,
  type ManagementDownstreamKey,
} from "./resourceQueries";

export function KeyEditor({
  value,
  onClose,
}: {
  value?: ManagementDownstreamKey;
  onClose: () => void;
}) {
  const [draft, setDraft] = useState({
    name: value?.name ?? "",
    key: value ? "" : generateDownstreamSkKey("sk-"),
    description: value?.description ?? "",
    groupName: value?.groupName ?? "",
    tags: value?.tags.join(", ") ?? "",
    enabled: value?.enabled ?? true,
    expiresAt: value?.expiresAt ?? "",
    maxCost: value?.maxCost === null || !value ? "" : String(value.maxCost),
    maxRequests:
      value?.maxRequests === null || !value ? "" : String(value.maxRequests),
    supportedModels: value?.supportedModels ?? [],
  });
  const [policy, setPolicy] = useState(
    JSON.stringify(
      {
        allowedRouteIds: value?.allowedRouteIds ?? [],
        siteWeightMultipliers: value?.siteWeightMultipliers ?? {},
        excludedSiteIds: value?.excludedSiteIds ?? [],
        excludedCredentialRefs: value?.excludedCredentialRefs ?? [],
      },
      null,
      2,
    ),
  );
  const action = useResourceAction();
  const patch = (change: Partial<typeof draft>) =>
    setDraft((previous) => ({ ...previous, ...change }));
  return (
    <Editor
      title={value ? "编辑下游密钥" : "创建下游密钥"}
      onClose={onClose}
      saving={action.busy}
      error={action.error}
      onSave={() => {
        void action
          .run(
            async (options) => {
              const parsed: unknown = JSON.parse(policy);
              if (
                !parsed ||
                typeof parsed !== "object" ||
                Array.isArray(parsed)
              )
                throw new Error("路由策略必须为 JSON 对象");
              const policyFields = parsed as Record<string, unknown>;
              const payload = {
                ...draft,
                ...(draft.key ? { key: draft.key } : { key: undefined }),
                description: draft.description || null,
                groupName: draft.groupName || null,
                tags: draft.tags
                  .split(",")
                  .map((tag) => tag.trim())
                  .filter(Boolean),
                expiresAt: draft.expiresAt || null,
                maxCost: draft.maxCost === "" ? null : Number(draft.maxCost),
                maxRequests:
                  draft.maxRequests === "" ? null : Number(draft.maxRequests),
                allowedRouteIds: policyFields.allowedRouteIds,
                siteWeightMultipliers: policyFields.siteWeightMultipliers,
                excludedSiteIds: policyFields.excludedSiteIds,
                excludedCredentialRefs: policyFields.excludedCredentialRefs,
              };
              return value
                ? api.updateManagementDownstreamKey(value.id, payload, options)
                : api.createManagementDownstreamKey(payload, options);
            },
            ["downstreamKeys", "routes"],
          )
          .then((result) => {
            if (result) onClose();
          });
      }}
    >
      <Field label="密钥名称">
        <Input
          required
          value={draft.name}
          onChange={(event) => patch({ name: event.target.value })}
        />
      </Field>
      <Field
        label={value ? "替换密钥" : "密钥"}
        hint={
          value
            ? "留空保留当前密钥；替换后旧密钥立即失效。"
            : "随机生成的真实调用密钥。"
        }
      >
        <Input
          required={!value}
          autoComplete="off"
          type="password"
          value={draft.key}
          onChange={(event) => patch({ key: event.target.value })}
        />
      </Field>
      <Button
        type="button"
        variant="secondary"
        onClick={() => patch({ key: generateDownstreamSkKey("sk-") })}
      >
        生成新密钥
      </Button>
      <Field label="额度上限（USD）" hint="留空表示不限；0 表示额度耗尽。">
        <Input
          type="number"
          min={0}
          step="0.01"
          value={draft.maxCost}
          onChange={(event) => patch({ maxCost: event.target.value })}
        />
      </Field>
      <Field label="请求次数上限" hint="留空表示不限；0 表示不可调用。">
        <Input
          type="number"
          min={0}
          step="1"
          value={draft.maxRequests}
          onChange={(event) => patch({ maxRequests: event.target.value })}
        />
      </Field>
      <Field
        label="到期时间"
        hint="留空表示不设到期时间；使用 ISO 时间，例如 2027-01-01T00:00:00Z。"
      >
        <Input
          value={draft.expiresAt}
          onChange={(event) => patch({ expiresAt: event.target.value })}
        />
      </Field>
      <ModelScope
        values={draft.supportedModels}
        onChange={(supportedModels) => patch({ supportedModels })}
      />
      <Toggle
        label="启用密钥"
        checked={draft.enabled}
        onChange={(enabled) => patch({ enabled })}
      />
      <Field label="分组">
        <Input
          value={draft.groupName}
          onChange={(event) => patch({ groupName: event.target.value })}
        />
      </Field>
      <Field label="标签" hint="用逗号分隔。">
        <Input
          value={draft.tags}
          onChange={(event) => patch({ tags: event.target.value })}
        />
      </Field>
      <Field label="备注">
        <Textarea
          value={draft.description}
          onChange={(event) => patch({ description: event.target.value })}
        />
      </Field>
      <Field
        label="高级路由策略"
        hint="路由 ID、站点权重、排除站点及凭据使用当前策略字段；提交时服务器验证。"
      >
        <Textarea
          rows={9}
          value={policy}
          onChange={(event) => setPolicy(event.target.value)}
        />
      </Field>
    </Editor>
  );
}
