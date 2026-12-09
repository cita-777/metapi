import { useRef, useState } from "react";
import { ApiError } from "../../../../api";
import { isRecord } from "../../../../valueHelpers";
import { Input } from "@/components/ui/controls";
import {
  Choice,
  Editor,
  Field,
  Toggle,
} from "@/components/shared/ManagementUi";
import { ModelScope } from "./ModelScope";
import { ResourceFeedback } from "./ResourceFeedback";
import {
  api,
  commandResult,
  commandWarnings,
  useAccounts,
  useResourceAction,
  type ManagementToken,
} from "./resourceQueries";

export function TokenEditor({
  value,
  connId,
  onClose,
}: {
  value?: ManagementToken;
  connId?: string;
  onClose: () => void;
}) {
  const accounts = useAccounts();
  const action = useResourceAction();
  const [draft, setDraft] = useState({
    accountId: String(value?.accountId ?? connId ?? ""),
    name: value?.name ?? "",
    group: value?.tokenGroup ?? "",
    enabled: value?.enabled ?? true,
    isDefault: value?.isDefault ?? false,
    modelAllowlist: value?.modelAllowlist ?? [],
    token: "",
    mode: "manual",
    unlimitedQuota: true,
    remainQuota: "",
    expiredTime: "",
    allowIps: "",
    modelLimits: "",
  });
  const [committedOwner, setCommittedOwner] = useState(value?.accountId);
  const [committedRevision, setCommittedRevision] = useState(
    value?.revision ?? 0,
  );
  const [savedTokenId, setSavedTokenId] = useState(value?.id);
  const [upstreamCreated, setUpstreamCreated] = useState(false);
  const operationKey = useRef(crypto.randomUUID());
  const patch = (change: Partial<typeof draft>) => {
    setDraft((previous) => ({ ...previous, ...change }));
    if (change.accountId !== undefined || change.token !== undefined)
      operationKey.current = crypto.randomUUID();
  };
  const connections = (accounts.data?.accounts ?? []).filter(
    (account) => account.credentialMode !== "apikey" && !account.oauthProvider,
  );
  const target = connections.find(
    (account) => String(account.id) === draft.accountId,
  );
  if (upstreamCreated) {
    return (
      <Editor
        title="创建令牌"
        description="上游已创建令牌。关闭后请同步上游令牌并核对结果。"
        onClose={onClose}
        error={action.error}
      />
    );
  }
  return (
    <Editor
      title={savedTokenId ? "编辑令牌" : "创建令牌"}
      onClose={onClose}
      saving={action.busy}
      error={action.error}
      onSave={() => {
        void action
          .run(
            async (options) => {
              if (!target) throw new Error("请选择可管理令牌的连接");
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
                group: draft.group,
                enabled: draft.enabled,
                isDefault: draft.enabled && draft.isDefault,
                modelAllowlist: draft.modelAllowlist,
                ...(draft.token ? { token: draft.token } : {}),
                ...(!savedTokenId && draft.mode === "upstream"
                  ? {
                      unlimitedQuota: draft.unlimitedQuota,
                      remainQuota: draft.unlimitedQuota
                        ? undefined
                        : Number(draft.remainQuota),
                      expiredTime: draft.expiredTime
                        ? Number(draft.expiredTime)
                        : undefined,
                      allowIps: draft.allowIps,
                      modelLimitsEnabled: Boolean(draft.modelLimits),
                      modelLimits: draft.modelLimits,
                    }
                  : {}),
              };
              if (
                !savedTokenId &&
                draft.mode === "manual" &&
                !draft.token.trim()
              )
                throw new Error("请填写完整令牌或选择上游创建");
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
          )
          .then((result) => {
            if (result && commandWarnings(commandResult(result)).length === 0)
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
          所属连接已迁移，剩余配置可继续保存。
        </p>
      )}
      <Field label="令牌名称">
        <Input
          required
          value={draft.name}
          onChange={(event) => patch({ name: event.target.value })}
        />
      </Field>
      <Field label="所属连接">
        <Choice
          label="所属连接"
          value={draft.accountId}
          options={connections.map((account) => ({
            value: String(account.id),
            label: `${account.displayName} · ${account.site.name}`,
            translate: false,
          }))}
          onChange={(accountId) => patch({ accountId, token: "" })}
        />
      </Field>
      {savedTokenId && target && target.id !== committedOwner && (
        <p className="text-sm">
          迁移需要新目标账户的完整令牌。服务器将从目标上游令牌列表验证归属，原通道会停用并等待重新验证。
        </p>
      )}
      {!savedTokenId && (
        <Field label="创建方式">
          <Choice
            label="创建方式"
            value={draft.mode}
            options={[
              { value: "manual", label: "手填已有令牌" },
              { value: "upstream", label: "在上游创建" },
            ]}
            onChange={(mode) => patch({ mode, token: "" })}
          />
        </Field>
      )}
      {(savedTokenId || draft.mode === "manual") && (
        <Field
          label={savedTokenId ? "替换或迁移凭据" : "完整令牌"}
          hint={
            savedTokenId
              ? "普通编辑留空保留；迁移所属连接必须提供目标账户的完整令牌。"
              : "掩码值会保持待补全，不能启用或设为默认。"
          }
        >
          <Input
            type="password"
            autoComplete="off"
            value={draft.token}
            onChange={(event) => patch({ token: event.target.value })}
          />
        </Field>
      )}
      <Field label="分组" hint="留空使用上游默认分组。">
        <Input
          value={draft.group}
          onChange={(event) => patch({ group: event.target.value })}
        />
      </Field>
      <Toggle
        label="启用令牌"
        checked={draft.enabled}
        onChange={(enabled) => patch({ enabled })}
      />
      <Toggle
        label="设为默认令牌"
        hint="默认变更后会重新读取同一连接的所有令牌。"
        checked={draft.enabled && draft.isDefault}
        disabled={!draft.enabled}
        onChange={(isDefault) => patch({ isDefault })}
      />
      <ModelScope
        label="Metapi 本地模型白名单"
        values={draft.modelAllowlist}
        onChange={(modelAllowlist) => patch({ modelAllowlist })}
      />
      <p className="text-xs text-muted-foreground">
        按实际发送到上游的模型名精确匹配；留空沿用现有可路由范围。此限制不会修改上游令牌的模型权限。
      </p>
      {!savedTokenId && draft.mode === "upstream" && (
        <>
          <Toggle
            label="上游不限额度"
            checked={draft.unlimitedQuota}
            onChange={(unlimitedQuota) => patch({ unlimitedQuota })}
          />
          {!draft.unlimitedQuota && (
            <Field label="上游额度">
              <Input
                required
                type="number"
                min={1}
                value={draft.remainQuota}
                onChange={(event) => patch({ remainQuota: event.target.value })}
              />
            </Field>
          )}
          <Field label="上游过期 Unix 时间" hint="留空使用上游默认值。">
            <Input
              type="number"
              value={draft.expiredTime}
              onChange={(event) => patch({ expiredTime: event.target.value })}
            />
          </Field>
          <Field label="上游 IP 白名单">
            <Input
              value={draft.allowIps}
              onChange={(event) => patch({ allowIps: event.target.value })}
            />
          </Field>
          <Field
            label="上游模型限制"
            hint="仅支持此能力的平台会应用；与 Metapi 本地白名单分别生效。"
          >
            <Input
              value={draft.modelLimits}
              onChange={(event) => patch({ modelLimits: event.target.value })}
            />
          </Field>
        </>
      )}
    </Editor>
  );
}
