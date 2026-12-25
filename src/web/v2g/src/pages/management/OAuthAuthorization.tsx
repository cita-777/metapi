import { useEffect, useRef, useState } from "react";
import { ExternalLink } from "lucide-react";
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
  useSystemProxy,
  identityChange,
  rebindAccountId,
  completedMessage = "授权已完成。",
  onAuthorized,
}: {
  provider: string;
  projectId: string;
  proxyUrl: string;
  /** 没有传时，重新授权沿用连接现在的设置。 */
  useSystemProxy?: boolean;
  identityChange?: {
    accountId: number;
    siteId: number;
    expectedRevision: number;
  };
  rebindAccountId?: number;
  /** 授权完成后还要用户再做一步时，写明下一步。 */
  completedMessage?: string;
  onAuthorized: (result: OAuthAuthorizationResult) => void;
}) {
  const action = useResourceAction();
  const callback = useResourceAction();
  const [session, setSession] = useState<OAuthStartResponse | null>(null);
  const [callbackUrl, setCallbackUrl] = useState("");
  const [manual, setManual] = useState(false);
  const [done, setDone] = useState(false);
  const [terminal, setTerminal] = useState<OAuthSessionInfo | null>(null);
  const [pollingError, setPollingError] = useState<string | Error>("");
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
    setPollingError(polling.error);
    setDone(true);
  }, [polling.error]);
  // 只有从其他设备访问时服务器才给出隧道命令，这时浏览器收不到回调，要手动粘贴地址。
  const tunnel = session?.instructions.sshTunnelCommand;
  return (
    <div className="space-y-3">
      <Button
        type="button"
        variant={session || rebindAccountId ? "secondary" : "default"}
        disabled={action.busy || !provider}
        onClick={() => {
          setDone(false);
          setSession(null);
          setTerminal(null);
          setPollingError("");
          setCallbackUrl("");
          setManual(false);
          delivered.current = "";
          void action.run(
            async (options) => {
              const next =
                rebindAccountId && !identityChange
                  ? await api.rebindOAuthConnection(
                      rebindAccountId,
                      {
                        // 改用系统代理时，原来单独的代理要让开。
                        ...(proxyUrl || useSystemProxy
                          ? { proxyUrl: proxyUrl || null }
                          : {}),
                        useSystemProxy,
                      },
                      options,
                    )
                  : await api.startOAuthProvider(
                      provider,
                      {
                        projectId: projectId || undefined,
                        initialStatus: "disabled",
                        proxyUrl: proxyUrl || undefined,
                        useSystemProxy,
                        identityChange,
                      },
                      options,
                    );
              setSession(next);
              return next;
            },
            [],
            "",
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
      {session && !terminal && (
        <div className="space-y-4 rounded-[18px] border border-[var(--cb-line-2)] p-4">
          <div className="flex flex-wrap items-center gap-3">
            <Button asChild size="sm">
              <a
                href={session.authorizationUrl}
                target="_blank"
                rel="noreferrer"
              >
                打开授权页面
                <ExternalLink />
              </a>
            </Button>
            {!tunnel && !manual && (
              <Button
                type="button"
                size="sm"
                variant="link"
                onClick={() => setManual(true)}
              >
                没有自动完成？
              </Button>
            )}
          </div>
          {(tunnel || manual) && (
            <>
              <Field
                label="授权后的页面地址"
                hint={
                  tunnel
                    ? "授权后会停在打不开的 localhost 页面，把它的完整地址粘贴到这里"
                    : "把授权后页面的完整地址粘贴到这里"
                }
              >
                <Input
                  autoComplete="off"
                  spellCheck={false}
                  placeholder={`${session.instructions.redirectUri}?code=…`}
                  value={callbackUrl}
                  onChange={(event) => setCallbackUrl(event.target.value)}
                />
              </Field>
              <Button
                type="button"
                size="sm"
                variant="secondary"
                disabled={!callbackUrl.trim() || callback.busy}
                onClick={() => {
                  void callback.run(
                    async (options) => {
                      const result = commandResult(
                        await api.submitOAuthManualCallback(
                          session.state,
                          callbackUrl.trim(),
                          options,
                        ),
                      );
                      setDone(false);
                      await polling.reload();
                      return result;
                    },
                    [],
                    "",
                  );
                }}
              >
                提交地址
              </Button>
            </>
          )}
          {tunnel && (
            <div className="space-y-1.5 text-xs text-muted-foreground">
              <p>也可以先在自己的电脑上运行这条命令，授权后会自动完成</p>
              <code className="block rounded-xl bg-[var(--cb-surface-2)] px-3 py-2 font-mono break-all">
                {tunnel}
              </code>
            </div>
          )}
        </div>
      )}
      {session && terminal?.status !== "error" && !pollingError && (
        <p role="status" className="text-xs">
          {terminal?.status === "prepared"
            ? "授权已完成，保存后更换为新的授权"
            : terminal?.status === "success"
              ? completedMessage
              : "等待授权完成…"}
        </p>
      )}
    </div>
  );
}
