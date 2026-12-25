import { useState } from "react";
import { Choice, Editor, Field } from "@/components/shared/ManagementUi";
import { TagPicker } from "@/components/shared/TagPicker";
import { Combobox } from "@/components/ui/combobox";
import { Input } from "@/components/ui/controls";
import { api, useResourceAction } from "./resourceQueries";

type GroupOperation = "keep" | "set" | "clear";

/** 给选中的几把密钥统一设置分组、追加标签。 */
export function KeyMetadata({
  ids,
  groups,
  tags,
  onClose,
  onSaved,
}: {
  ids: number[];
  groups: readonly string[];
  tags: readonly string[];
  onClose: () => void;
  onSaved: () => void;
}) {
  const [draft, setDraft] = useState({ operation: "keep" as GroupOperation, group: "", tags: [] as string[] });
  const action = useResourceAction();
  const patch = (change: Partial<typeof draft>) => setDraft((previous) => ({ ...previous, ...change }));
  const group = draft.group.trim();
  const [missing, setMissing] = useState(false);
  return (
    <Editor
      title="分组和标签"
      description={`${ids.length} 把密钥`}
      draft={draft}
      saving={action.busy}
      error={missing && !group ? "请填写分组名称" : action.error}
      onClose={onClose}
      onSave={() => {
        if (draft.operation === "keep" && draft.tags.length === 0) {
          onClose();
          return;
        }
        if (draft.operation === "set" && !group) {
          setMissing(true);
          return;
        }
        void action
          .run(
            (options) =>
              api.batchDownstreamApiKeys(
                {
                  ids,
                  action: "updateMetadata",
                  groupOperation: draft.operation,
                  ...(draft.operation === "set" ? { groupName: group } : {}),
                  tagOperation: draft.tags.length > 0 ? "append" : "keep",
                  tags: draft.tags,
                },
                options,
              ),
            ["downstreamKeys"],
            "分组和标签已更新",
          )
          .then((result) => {
            if (result) onSaved();
          });
      }}
    >
      <Field group label="分组">
        <Choice
          tiles
          label="分组"
          value={draft.operation}
          onChange={(operation) => patch({ operation: operation as GroupOperation })}
          options={[
            { value: "keep", label: "不改" },
            { value: "set", label: "改为" },
            { value: "clear", label: "清除分组" },
          ]}
        />
        {draft.operation === "set" &&
          (groups.length > 0 ? (
            <Combobox
              aria-label="分组名称"
              translateLabels={false}
              customHint="使用输入的名称"
              placeholder="选择或输入"
              options={[...new Set([...groups, draft.group].filter(Boolean))].map((name) => ({ value: name, label: name }))}
              value={draft.group}
              onValueChange={(value) => patch({ group: value })}
            />
          ) : (
            <Input
              aria-label="分组名称"
              value={draft.group}
              onChange={(event) => patch({ group: event.target.value })}
            />
          ))}
      </Field>
      <Field group label="追加标签">
        <TagPicker
          label="追加标签"
          placeholder="输入标签"
          available={tags}
          values={draft.tags}
          onChange={(next) => patch({ tags: next })}
        />
      </Field>
    </Editor>
  );
}
