import { withTimeout } from '../shared/async.js';
import { ANYROUTER_REQUEST_TIMEOUT_MS, isAnyRouterAccessToken } from './platforms/anyrouter.js';
import type { PlatformAdapter, TokenVerificationOptions } from './platforms/base.js';

export const ACCOUNT_VERIFY_TIMEOUT_MS = 10_000;

export function buildAccountVerifyTimeoutMessage(timeoutMs = ACCOUNT_VERIFY_TIMEOUT_MS): string {
  return `令牌验证超时（${Math.max(1, Math.round(timeoutMs / 1000))}s）`;
}

/** 预览、新建和换绑各自做一次服务端验证，不跨请求缓存资料或凭据。 */
export function prepareAccountTokenVerification(
  site: { platform: string; url: string },
  adapter: PlatformAdapter,
  token: string,
  platformUserId?: number,
) {
  const anyRouterToken = isAnyRouterAccessToken(site.platform, site.url, token);
  const timeoutMs = anyRouterToken ? ANYROUTER_REQUEST_TIMEOUT_MS : ACCOUNT_VERIFY_TIMEOUT_MS;
  const verify = () => adapter.verifyToken(site.url, token, platformUserId);
  const verifyWithTimeout = async (onApiTokens?: TokenVerificationOptions['onApiTokens']) => {
    // 验证资料和发现 Key 共用本次截止时间，迟到的结果不能继续发起补全请求。
    const controller = anyRouterToken ? new AbortController() : undefined;
    const run = controller
      ? () => adapter.verifyToken(site.url, token, platformUserId, { signal: controller.signal, onApiTokens })
      : verify;
    try {
      return await withTimeout(run, timeoutMs, buildAccountVerifyTimeoutMessage(timeoutMs));
    } catch (error) {
      controller?.abort(error);
      throw error;
    }
  };
  return {
    skipDiagnostics: anyRouterToken,
    verify: verifyWithTimeout,
    // 其他平台更换凭据时沿用适配器原有的超时设置。
    verifyReplacement: anyRouterToken ? verifyWithTimeout : verify,
  };
}
