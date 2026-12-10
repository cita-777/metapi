import { useEffect, useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/controls";
import { Field } from "@/components/shared/ManagementUi";
import { useDomainResource } from "@/app/domainResources";
import { api, commandResult, useResourceAction } from "./resourceQueries";
import { ResourceFeedback } from "./ResourceFeedback";
import type { OAuthStartResponse, OAuthSessionInfo } from "../../../../api";

export type OAuthAuthorizationResult = {
  accountId: number;
  state: string;
  prepared: boolean;
  identityRevision?: number;
};

export function OAuthAuthorization({
  provider,
  projectId,
  proxyUrl,
  identityChange,
  rebindAccountId,
  onAuthorized,
}: {
  provider: string;
  projectId: string;
  proxyUrl: string;
  identityChange?: {
    accountId: number;
    siteId: number;
    expectedRevision: number;
  };
  rebindAccountId?: number;
  onAuthorized: (result: OAuthAuthorizationResult) => void;
}) {
  const action = useResourceAction();
  const callback = useResourceAction();
  const [session, setSession] = useState<OAuthStartResponse | null>(null);
  const [callbackUrl, setCallbackUrl] = useState("");
  const [done, setDone] = useState(false);
  const [terminal, setTerminal] = useState<OAuthSessionInfo | null>(null);
  const [pollingError, setPollingError] = useState("");
  const delivered = useRef("");
  const polling = useDomainResource(
    ["oauth"],
    (signal) => api.getOAuthSession(session?.state ?? "", { signal }),
    {
      resourceKey: session?.state ?? "",
      enabled: Boolean(session) && !done,
      pollIntervalMs: 2000,
    },
  );
  useEffect(() => {
    const result = polling.data;
    if (!session || !result || result.state !== session.state) return;
    if (result.status === "pending") return;
    setTerminal(result);
    setDone(true);
    if (result.status === "error") return;
    const accountId = result.accountId ?? identityChange?.accountId;
    if (!accountId) return;
    if (
      result.status === "success" &&
      (!Number.isSafeInteger(result.identityRevision) ||
        (result.identityRevision ?? 0) <= 0)
    ) {
      setPollingError(
        "授权已完成，但服务器未返回本次授权的身份代次，请重新读取连接",
      );
      return;
    }
    const deliveryKey = `${result.state}:${result.status}:${result.identityRevision ?? "prepared"}`;
    if (delivered.current === deliveryKey) return;
    delivered.current = deliveryKey;
    onAuthorized({
      accountId,
      state: result.state,
      prepared: result.status === "prepared",
      identityRevision: result.identityRevision,
    });
  }, [polling.data, session, identityChange?.accountId, onAuthorized]);
  useEffect(() => {
    if (!polling.error) return;
    setPollingError(polling.error.message);
    setDone(true);
  }, [polling.error]);
  return (
    <div className="space-y-3">
      <Button
        type="button"
        variant="secondary"
        disabled={action.busy || !provider}
        onClick={() => {
          setDone(false);
          setSession(null);
          setTerminal(null);
          setPollingError("");
          delivered.current = "";
          void action.run(
            async (options) => {
              const next =
                rebindAccountId && !identityChange
                  ? await api.rebindOAuthConnection(
                      rebindAccountId,
                      { ...(proxyUrl ? { proxyUrl } : {}) },
                      options,
                    )
                  : await api.startOAuthProvider(
                      provider,
                      {
                        projectId: projectId || undefined,
                        initialStatus: "disabled",
                        proxyUrl: proxyUrl || undefined,
                        identityChange,
                      },
                      options,
                    );
              setSession(next);
              return next;
            },
            [],
            "授权会话已开始",
          );
        }}
      >
        {action.busy
          ? "正在准备授权…"
          : session
            ? "重新开始授权"
            : "开始 OAuth 授权"}
      </Button>
      <ResourceFeedback
        error={
          action.error ||
          pollingError ||
          (terminal?.status === "error"
            ? (terminal.error ?? "授权失败")
            : "") ||
          callback.error
        }
        notice={callback.notice}
      />
      {session && (
        <>
          <a
            className="block break-all text-sm text-[var(--cb-primary-ink)] underline"
            href={session.authorizationUrl}
            target="_blank"
            rel="noreferrer"
          >
            在新窗口打开授权页面
          </a>
          <p role="status" className="text-xs">
            {terminal?.status === "prepared"
              ? "授权已验证，保存后才会变更连接身份。"
              : terminal?.status === "success"
                ? "授权已完成。"
                : done
                  ? "会话读取已停止，请检查错误后重试。"
                  : "等待提供商回调…"}
          </p>
          <Field
            label="手动回调 URL"
            hint="远程部署或回调未自动返回时，粘贴授权后浏览器地址。"
          >
            <Input
              autoComplete="off"
              value={callbackUrl}
              onChange={(event) => setCallbackUrl(event.target.value)}
            />
          </Field>
          <Button
            type="button"
            size="sm"
            variant="secondary"
            disabled={!callbackUrl || callback.busy}
            onClick={() => {
              void callback.run(
                async (options) => {
                  const result = commandResult(
                    await api.submitOAuthManualCallback(
                      session.state,
                      callbackUrl,
                      options,
                    ),
                  );
                  setDone(false);
                  await polling.reload();
                  return result;
                },
                [],
                "回调已提交",
              );
            }}
          >
            提交回调
          </Button>
          {session.instructions.sshTunnelCommand && (
            <p className="break-all font-mono text-xs">
              {session.instructions.sshTunnelCommand}
            </p>
          )}
        </>
      )}
    </div>
  );
}
