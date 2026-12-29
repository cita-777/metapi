import { useLayoutEffect, useRef, useState } from "react";
import { ExternalLink } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/controls";
import { Field } from "@/components/shared/ManagementUi";
import { useIsPresent } from "motion/react";
import { oauthRecoveryMessage, oauthSessionNotFoundMessage } from "../../../../../shared/oauthRecovery.js";
import { getAuthSession } from "../../../../authSession";
import { invalidateDomains } from "@/app/domainResources";
import { api, useResourceAction } from "./resourceQueries";
import { ResourceFeedback } from "./ResourceFeedback";
import { ApiError, type OAuthStartResponse, type OAuthSessionInfo } from "../../../../api";

export type OAuthAuthorizationResult = {
  accountId: number;
  sessionId: string;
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
  expectedIdentityRevision,
  completedMessage = "授权已完成。",
  onAuthorized,
  onReset,
}: {
  provider: string;
  projectId: string;
  proxyUrl: string | null;
  /** 没有传时，重新授权沿用连接现在的设置。 */
  useSystemProxy?: boolean;
  identityChange?: {
    accountId: number;
    siteId: number;
    expectedRevision: number;
  };
  rebindAccountId?: number;
  expectedIdentityRevision?: number;
  /** 授权完成后还要用户再做一步时，写明下一步。 */
  completedMessage?: string;
  onReset?: () => void;
  onAuthorized: (result: OAuthAuthorizationResult) => void;
}) {
  const action = useResourceAction();
  const present = useIsPresent();
  const [session, setSession] = useState<OAuthStartResponse | null>(null);
  const [callbackUrl, setCallbackUrl] = useState("");
  const [manual, setManual] = useState(false);
  const [sending, setSending] = useState(false);
  const [terminal, setTerminal] = useState<OAuthSessionInfo | null>(null);
  const [error, setError] = useState("");
  const active = useRef<AbortController | null>(null);
  // 提交身份后，代次和授权方式会改变，同一会话的订阅可能从头开始。
  const preparedSessionId = useRef<string | null>(null);
  const target = identityChange?.accountId ?? rebindAccountId;
  const prepared = !!identityChange;
  const handlers = useRef({ onAuthorized, onReset });
  useLayoutEffect(() => { handlers.current = { onAuthorized, onReset }; });
  const accept = useRef<(result: OAuthSessionInfo) => void>(() => {});
  useLayoutEffect(() => {
    if (!present || !session) return;
    const controller = new AbortController();
    const auth = getAuthSession();
    active.current = controller;
    const { signal } = controller;
    const reset = () => {
      controller.abort();
      setSession(null);
      setTerminal(null);
      handlers.current.onReset?.();
      setCallbackUrl("");
      setError("");
    };
    auth.signal.addEventListener("abort", reset, { once: true });
    // 回填和通知可能同时完成。每次只交付一个结果，待确认时继续监听过期和冲突。
    const finish = (result: OAuthSessionInfo) => {
      if (signal.aborted || result.sessionId !== session.sessionId ||
          result.provider !== provider || result.status === "pending") return;
      const preparedDelivered = preparedSessionId.current === result.sessionId;
      if (result.status === "prepared") {
        if (preparedDelivered || !prepared || !target) return;
        preparedSessionId.current = result.sessionId;
        handlers.current.onAuthorized({ accountId: target, sessionId: result.sessionId, prepared: true });
      } else {
        controller.abort();
        setSession(null);
      }
      setTerminal(result);
      setCallbackUrl("");
      setSending(false);
      setError("");
      if (result.status === "prepared") return;
      if (result.status === "error") {
        handlers.current.onReset?.();
        const recovery = result.recovery;
        if (recovery && (target == null || target === recovery.accountId)) {
          invalidateDomains(["accounts", "sites", "oauth"], auth);
          setError(oauthRecoveryMessage(recovery));
        } else {
          setError(result.code === "identity_conflict" ? "连接身份已变更，请重新读取连接" : "授权失败");
        }
        return;
      }
      if (target && target !== result.accountId) {
        handlers.current.onReset?.();
        setError("连接身份已变更，请重新读取连接");
        return;
      }
      // 已由保存操作提交的身份变更，沿用其回执，不能再作为新的重绑交付。
      if (preparedDelivered) return;
      if (prepared) {
        setError("连接身份已变更，请重新读取连接");
        return;
      }
      handlers.current.onAuthorized({
        accountId: result.accountId, sessionId: result.sessionId, prepared: false, identityRevision: result.identityRevision,
      });
    };
    accept.current = finish;
    void api.watchOAuthSession(session.sessionId, { signal, onPrepared: finish }).then(finish, (failure) => {
      if (signal.aborted) return;
      reset();
      setError(failure instanceof Error && failure.message === oauthSessionNotFoundMessage
        ? failure.message : "无法确认授权结果，请先刷新连接列表核对");
    });
    return () => {
      auth.signal.removeEventListener("abort", reset);
      accept.current = () => {};
      controller.abort();
    };
  }, [session, present, provider, target, prepared, expectedIdentityRevision]);
  // 只有从其他设备访问时服务器才给出隧道命令，这时浏览器收不到回调，要手动粘贴地址。
  const tunnel = session?.instructions.sshTunnelCommand;
  return (
    <div className="space-y-3">
      <Button
        type="button"
        variant={session || terminal || rebindAccountId ? "secondary" : "default"}
        disabled={action.busy || !provider}
        onClick={() => {
          active.current?.abort();
          onReset?.();
          setSending(false);
          setSession(null);
          setTerminal(null);
          setError("");
          setCallbackUrl("");
          setManual(false);
          void action.run(
            async (options) => {
              if (rebindAccountId && !expectedIdentityRevision)
                throw new Error("连接身份已变更，请重新读取连接");
              const next = identityChange
                ? await api.prepareOAuthIdentity({
                    provider, identityChange, projectId: projectId || undefined,
                    proxyUrl: proxyUrl || undefined, useSystemProxy,
                  }, options)
                : rebindAccountId && expectedIdentityRevision
                  ? await api.startOAuthRebind(
                      rebindAccountId,
                      {
                        expectedIdentityRevision,
                        // 改用系统代理时，原来单独的代理要让开。
                        ...(proxyUrl === null || proxyUrl || useSystemProxy
                          ? { proxyUrl: proxyUrl || null }
                          : {}),
                        useSystemProxy,
                      },
                      options,
                    )
                  : await api.startOAuthSession(
                      provider,
                      {
                        projectId: projectId || undefined,
                        initialStatus: "disabled",
                        proxyUrl: proxyUrl || undefined,
                        useSystemProxy,
                      },
                      options,
                    );
              return next;
            },
            [],
            "",
          ).then((next) => { if (next) setSession(next); });
        }}
      >
        {action.busy
          ? "正在准备授权…"
          : session || terminal
            ? "重新开始授权"
            : "开始 OAuth 授权"}
      </Button>
      <ResourceFeedback error={action.error || error} />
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
                disabled={!callbackUrl.trim() || sending}
                onClick={() => {
                  const current = active.current;
                  if (!current || current.signal.aborted) return;
                  setSending(true);
                  setError("");
                  void api.submitOAuthCallback(session.sessionId, callbackUrl.trim(), { signal: current.signal })
                    .then((result) => {
                      if (!current.signal.aborted) accept.current(result);
                    }, (failure) => {
                      if (current.signal.aborted) return;
                      if (failure instanceof ApiError && failure.status === 400)
                        setError("授权参数或回调地址无效");
                      else if (failure instanceof ApiError && failure.status === 404)
                        setError(oauthSessionNotFoundMessage);
                      else setError("无法确认授权结果，请先刷新连接列表核对");
                    })
                    .finally(() => { if (!current.signal.aborted) setSending(false); });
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
      {(session || terminal) && terminal?.status !== "error" && !error && (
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
