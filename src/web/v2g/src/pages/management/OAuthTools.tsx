import { useState } from "react";
import { X } from "lucide-react";
import { useErrorText } from "@/components/shared/ErrorText";
import { FilePicker } from "@/components/shared/FilePicker";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/controls";
import { Textarea } from "@/components/ui/primitives";
import {
  Choice,
  ConfirmButton,
  Editor,
  Field,
  FormSection,
  Toggle,
} from "@/components/shared/ManagementUi";
import type { ApiRequestOptions, OAuthRouteUnitStrategy } from "../../../../api";
import { isRecord } from "../../../../valueHelpers";
import {
  api,
  commandResult,
  commandWarnings,
  useResourceAction,
} from "./resourceQueries";

export type EditableRouteUnit = {
  id: number;
  name: string;
  strategy: OAuthRouteUnitStrategy;
};

/** 一段 JSON 里可以是一个凭据，也可以是一组。 */
function parseCredentials(text: string, source: string): Record<string, unknown>[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error(`${source}不是有效的 JSON`);
  }
  const items = Array.isArray(parsed) ? parsed : [parsed];
  if (items.length === 0 || !items.every(isRecord))
    throw new Error(`${source}里没有凭据`);
  return items;
}

/** 把其他工具保存的授权 JSON 导入为连接。 */
export function OAuthImport({ onClose }: { onClose: () => void }) {
  const errorText = useErrorText();
  const [json, setJson] = useState("");
  const [files, setFiles] = useState<{ name: string; text: string }[]>([]);
  const [proxyUrl, setProxyUrl] = useState("");
  const [useSystemProxy, setUseSystemProxy] = useState(false);
  const action = useResourceAction();
  const importCredentials = async (options: ApiRequestOptions) => {
    const result = await api.importOAuthConnections(
      {
        items: [
          ...files.flatMap((file) => parseCredentials(file.text, `${file.name} `)),
          ...(json.trim() ? parseCredentials(json, "粘贴的内容") : []),
        ],
        ...(useSystemProxy ? { useSystemProxy } : {}),
        ...(!useSystemProxy && proxyUrl.trim()
          ? { proxyUrl: proxyUrl.trim() }
          : {}),
      },
      options,
    );
    // 拼接账号名后，整条提示就无法再按服务端的原文匹配词条了。
    return {
      ...result,
      items: result.items.map((item) => item.message ? { ...item, message: errorText(item.message) } : item),
    };
  };
  return (
    <Editor
      title="导入 OAuth 凭据"
      onClose={onClose}
      saving={action.busy}
      saveLabel="导入"
      savingLabel="正在导入…"
      error={action.error}
      draft={{ json, files, proxyUrl, useSystemProxy }}
      onSave={() => {
        void action
          .run(
            importCredentials,
            ["oauth", "accounts", "sites", "models", "routes"],
            "凭据已导入",
          )
          .then((result) => {
            if (result && commandWarnings(commandResult(result)).length === 0)
              onClose();
          });
      }}
    >
      <FilePicker
        multiple
        label="选择 JSON 文件"
        accept=".json,application/json"
        disabled={action.busy}
        onChange={(event) => {
          const picked = [...(event.target.files ?? [])];
          // 清空后，再次选择同一个文件也会触发。
          event.target.value = "";
          void Promise.all(
            picked.map(async (file) => ({
              name: file.name,
              text: await file.text(),
            })),
          ).then((added) => {
            setFiles((previous) => [
              ...previous.filter(
                ({ name }) => !added.some((file) => file.name === name),
              ),
              ...added,
            ]);
          });
        }}
      />
      {files.length > 0 && (
        <ul aria-label="已选的文件" className="flex flex-wrap gap-1.5">
          {files.map(({ name }) => (
            <li
              key={name}
              className="cb-well flex h-8 max-w-full items-center gap-2 rounded-full pr-1 pl-3 text-xs font-medium"
            >
              <span translate="no" className="truncate">
                {name}
              </span>
              <Button
                size="icon-xs"
                variant="ghost"
                aria-label={`移除 ${name}`}
                onClick={() =>
                  setFiles((previous) =>
                    previous.filter((file) => file.name !== name),
                  )
                }
              >
                <X />
              </Button>
            </li>
          ))}
        </ul>
      )}
      <Field label="凭据 JSON" hint="粘贴数组可以一次导入多个">
        <Textarea
          required={files.length === 0}
          autoComplete="off"
          spellCheck={false}
          className="font-mono"
          rows={10}
          placeholder={
            '{"type": "codex", "access_token": "…", "refresh_token": "…"}'
          }
          value={json}
          onChange={(event) => setJson(event.target.value)}
        />
      </Field>
      <FormSection title="代理">
        <Toggle
          label="使用系统代理"
          checked={useSystemProxy}
          onChange={setUseSystemProxy}
        />
        {!useSystemProxy && (
          <Field label="代理地址">
            <Input
              autoComplete="off"
              placeholder="http://127.0.0.1:7890"
              value={proxyUrl}
              onChange={(event) => setProxyUrl(event.target.value)}
            />
          </Field>
        )}
      </FormSection>
    </Editor>
  );
}

/** 新建时传所选连接，编辑时传已有的路由单元。 */
export function OAuthRouteUnitEditor({
  accountIds = [],
  unit,
  onClose,
}: {
  accountIds?: number[];
  unit?: EditableRouteUnit;
  onClose: () => void;
}) {
  const [name, setName] = useState(unit?.name ?? "");
  const [strategy, setStrategy] = useState<OAuthRouteUnitStrategy>(
    unit?.strategy ?? "round_robin",
  );
  const action = useResourceAction();
  return (
    <Editor
      title={unit ? "编辑路由单元" : "设置路由单元"}
      description="把同一提供商的多个授权连接合并成一条通道"
      onClose={onClose}
      saving={action.busy}
      error={action.error}
      saveLabel={unit ? undefined : "保存"}
      draft={{ name, strategy }}
      onSave={() => {
        void action
          .run(
            (options) =>
              unit
                ? api.updateOAuthRouteUnit(unit.id, { name, strategy }, options)
                : api.createOAuthRouteUnit(
                    { accountIds, name, strategy },
                    options,
                  ),
            ["oauth", "routes"],
            "路由单元已保存",
          )
          .then((result) => {
            if (result) onClose();
          });
      }}
    >
      <Field label="路由单元名称">
        <Input
          required
          value={name}
          onChange={(event) => setName(event.target.value)}
        />
      </Field>
      <Field label="使用顺序">
        <Choice
          label="使用顺序"
          value={strategy}
          onChange={(next) => setStrategy(next as OAuthRouteUnitStrategy)}
          options={[
            { value: "round_robin", label: "轮流使用" },
            {
              value: "stick_until_unavailable",
              label: "一直用同一个，不可用时再换",
            },
          ]}
        />
      </Field>
      {unit && (
        <ConfirmButton
          size="sm"
          variant="secondary"
          disabled={action.busy}
          title="解除这个路由单元？"
          description="连接会保留，各自作为单独的通道。"
          confirmLabel="确认解除"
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
        >
          解除路由单元
        </ConfirmButton>
      )}
    </Editor>
  );
}
