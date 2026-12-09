import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/controls";
import { Textarea } from "@/components/ui/primitives";
import {
  Choice,
  DeleteAction,
  Editor,
  Field,
} from "@/components/shared/ManagementUi";
import type { OAuthRouteUnitStrategy } from "../../../../api";
import { api, useResourceAction } from "./resourceQueries";
import { ResourceFeedback } from "./ResourceFeedback";

export type EditableRouteUnit = {
  id: number;
  name: string;
  strategy: OAuthRouteUnitStrategy;
};

export function OAuthTools({
  selectedIds,
  unit,
  onClose,
}: {
  selectedIds: number[];
  unit?: EditableRouteUnit;
  onClose: () => void;
}) {
  const [name, setName] = useState(unit?.name ?? "");
  const [strategy, setStrategy] = useState<OAuthRouteUnitStrategy>(
    unit?.strategy ?? "round_robin",
  );
  const [json, setJson] = useState("");
  const action = useResourceAction();

  return (
    <Editor
      title={unit ? "编辑 OAuth 路由单元" : "OAuth 导入与路由单元"}
      onClose={onClose}
    >
      <ResourceFeedback error={action.error} notice={action.notice} />
      {!unit && (
        <>
          <Field
            label="导入凭据 JSON"
            hint="凭据仅发送到服务器的专用导入接口。"
          >
            <Textarea
              autoComplete="off"
              rows={6}
              value={json}
              onChange={(event) => setJson(event.target.value)}
            />
          </Field>
          <Button
            disabled={action.busy || !json.trim()}
            onClick={() => {
              void action
                .run(
                  async (options) => {
                    const parsed: unknown = JSON.parse(json);
                    if (!parsed || typeof parsed !== "object")
                      throw new Error("请填写 JSON 对象或数组");
                    return api.importOAuthConnections(
                      Array.isArray(parsed)
                        ? { items: parsed }
                        : (parsed as Record<string, unknown>),
                      options,
                    );
                  },
                  ["oauth", "accounts", "sites", "models", "routes"],
                  "OAuth 导入已处理",
                )
                .then((result) => {
                  if (result) setJson("");
                });
            }}
          >
            导入
          </Button>
          <p className="text-sm">
            当前选中 {selectedIds.length}{" "}
            条连接用于路由单元，至少需要两条同提供商连接。
          </p>
        </>
      )}
      <Field label="路由单元名称">
        <Input value={name} onChange={(event) => setName(event.target.value)} />
      </Field>
      <Choice
        label="路由单元策略"
        value={strategy}
        onChange={(next) => setStrategy(next as OAuthRouteUnitStrategy)}
        options={[
          { value: "round_robin", label: "轮询" },
          { value: "stick_until_unavailable", label: "保持当前成员直到不可用" },
        ]}
      />
      <div className="flex items-center gap-2">
        <Button
          disabled={
            action.busy || !name.trim() || (!unit && selectedIds.length < 2)
          }
          onClick={() => {
            void action.run(
              (options) =>
                unit
                  ? api.updateOAuthRouteUnit(
                      unit.id,
                      { name, strategy },
                      options,
                    )
                  : api.createOAuthRouteUnit(
                      { accountIds: selectedIds, name, strategy },
                      options,
                    ),
              ["oauth", "routes"],
              "路由单元已保存",
            );
          }}
        >
          保存路由单元
        </Button>
        {unit && (
          <DeleteAction
            title={unit.name}
            description="解除路由单元，保留成员连接。"
            onConfirm={() => {
              void action
                .run(
                  (options) => api.deleteOAuthRouteUnit(unit.id, options),
                  ["oauth", "routes"],
                  "路由单元已解除",
                )
                .then((result) => {
                  if (result) onClose();
                });
            }}
          />
        )}
      </div>
    </Editor>
  );
}
