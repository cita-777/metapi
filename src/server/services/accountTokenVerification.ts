import { getAdapter } from './platforms/index.js';
import { withAccountProxyOverride, withSiteRecordProxyRequestInit, type SiteProxyConfigLike } from './siteProxy.js';
import { normalizePlatformAlias } from '../../shared/platformIdentity.js';
import {
  AccountVerificationError, diagnoseAccountVerificationFailure, isVerificationTimeoutError,
  type AccountVerificationFailureReason,
} from './accountVerificationDiagnostics.js';
import { withTimeout } from '../shared/async.js';
import { NEW_API_ACCESS_TOKEN_TIMEOUT_MS, usesNewApiAccessToken } from './platforms/newApiProtocol.js';
import type { PlatformAdapter, TokenVerificationOptions } from './platforms/base.js';

export const ACCOUNT_VERIFY_TIMEOUT_MS = 10_000;

export function buildAccountVerifyTimeoutMessage(timeoutMs = ACCOUNT_VERIFY_TIMEOUT_MS): string {
  return `令牌验证超时（${Math.max(1, Math.round(timeoutMs / 1000))}s）`;
}

/** 预览、新建和换绑各自做一次服务端验证，不跨请求缓存资料或凭据。 */
export function prepareAccountTokenVerification(
  site: { platform: string; url: string } & SiteProxyConfigLike,
  adapter: PlatformAdapter,
  token: string,
  platformUserId?: number,
  expectedPlatformUserId?: number,
) {
  const siteAccessToken = usesNewApiAccessToken(site.platform, token);
  const timeoutMs = siteAccessToken ? NEW_API_ACCESS_TOKEN_TIMEOUT_MS : ACCOUNT_VERIFY_TIMEOUT_MS;
  const platform = normalizePlatformAlias(adapter.platformName || site.platform);
  const newApi = platform === 'new-api';
  const diagnose = async (apiKeyBaseUrl?: string) => {
    if (siteAccessToken) return null;
    const { reason } = await diagnoseAccountVerificationFailure({
      baseUrl: apiKeyBaseUrl ?? site.url, accessToken: token, platformUserId, skipRawShieldDetection: newApi,
      reportInvalidAccessToken: newApi && !apiKeyBaseUrl,
      requestInit: (headers, signal) => withSiteRecordProxyRequestInit(site, { headers, signal, redirect: 'error' }),
    });
    return reason ? new AccountVerificationError(reason) : null;
  };
  const verify = async (mode: 'preview' | 'create' | 'replace', onApiTokens?: TokenVerificationOptions['onApiTokens']) => {
    // 换绑时除站点级访问令牌外沿用适配器原有的超时设置。
    const limited = mode !== 'replace' || siteAccessToken;
    const controller = limited && newApi ? new AbortController() : undefined;
    let profileResult: AccountVerificationFailureReason | undefined;
    const run = () => {
      if (platform === 'gemini') return adapter.verifyToken(site.url, token, platformUserId, { site });
      if (!controller) return adapter.verifyToken(site.url, token, platformUserId);
      return adapter.verifyToken(site.url, token, platformUserId, {
        signal: controller.signal, onApiTokens, onProfileResult: (reason) => { profileResult = reason; },
      });
    };
    const canDiagnose = !siteAccessToken && (newApi || mode === 'preview');
    let result;
    try {
      result = await (limited ? withTimeout(run, timeoutMs, buildAccountVerifyTimeoutMessage(timeoutMs)) : run());
    } catch (error) {
      controller?.abort(error);
      if (canDiagnose && isVerificationTimeoutError(error)) {
        if (profileResult) throw new AccountVerificationError(profileResult);
        if (profileResult === undefined) throw (await diagnose()) ?? error;
      }
      throw error;
    }
    // 请求头里的提示值可能是从用户名推断的。只有明确约束的身份才参与比对。
    if (result?.tokenType === 'session' && expectedPlatformUserId !== undefined
      && result.platformUserId !== undefined && result.platformUserId !== expectedPlatformUserId) {
      throw new AccountVerificationError('invalid-user-id');
    }
    if (result?.tokenType === 'unknown' && canDiagnose) {
      if (result.failureReason) throw new AccountVerificationError(result.failureReason);
      const failure = await diagnose();
      if (failure) throw failure;
    }
    return result;
  };
  return {
    diagnose,
    verify: () => verify('create'),
    verifyPreview: () => verify('preview'),
    verifyReplacement: (onApiTokens?: TokenVerificationOptions['onApiTokens']) => verify('replace', onApiTokens),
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
