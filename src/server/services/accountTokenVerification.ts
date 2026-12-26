import { getAdapter } from './platforms/index.js';
import { withAccountProxyOverride } from './siteProxy.js';
import { withTimeout } from '../shared/async.js';
import { NEW_API_ACCESS_TOKEN_TIMEOUT_MS, usesNewApiAccessToken } from './platforms/newApiProtocol.js';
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
  const siteAccessToken = usesNewApiAccessToken(site.platform, token);
  const timeoutMs = siteAccessToken ? NEW_API_ACCESS_TOKEN_TIMEOUT_MS : ACCOUNT_VERIFY_TIMEOUT_MS;
  const verify = () => adapter.verifyToken(site.url, token, platformUserId);
  const verifyWithTimeout = async (onApiTokens?: TokenVerificationOptions['onApiTokens']) => {
    // 验证资料和发现 Key 共用本次截止时间，迟到的结果不能继续发起补全请求。
    const controller = siteAccessToken ? new AbortController() : undefined;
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
    skipDiagnostics: siteAccessToken,
    verify: verifyWithTimeout,
    // 其他平台更换凭据时沿用适配器原有的超时设置。
    verifyReplacement: siteAccessToken ? verifyWithTimeout : verify,
  };
}

/** 两种 Key 都由同一身份接口判定。不要用公开目录或面板诊断做第二次判断。 */
export async function verifyTypedKey(
  site: { platform: string; url: string }, adapter: PlatformAdapter, key: string, mode: 'apikey' | 'session' | 'auto',
) {
  const result = await prepareAccountTokenVerification(site, adapter, key).verify();
  if (result.tokenType === 'unknown') throw new Error('OpenRouter 未返回 Key 类型');
  if (mode === 'apikey' && result.tokenType !== mode) throw new Error('这是管理 Key，请切换到管理 Key 模式');
  if (mode === 'session' && result.tokenType !== mode) throw new Error('这是普通 API Key，请切换到 API Key 模式');
  return result;
}

/** 粘贴或更新模型 Key 时先核对类型，使用所属连接的代理。 */
export async function verifyModelKey(
  site: { platform: string; url: string }, key: string, proxyUrl?: string | null,
) {
  const adapter = getAdapter(site.platform);
  if (!adapter) throw new Error('OpenRouter Key 验证失败');
  await withAccountProxyOverride(proxyUrl, () => verifyTypedKey(site, adapter, key, 'apikey'));
}
