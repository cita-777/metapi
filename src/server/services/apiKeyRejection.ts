import { stripTrailingSlashes } from '../../shared/urlNormalization.js';
import { fetch } from 'undici';
import type { schema } from '../db/index.js';
import { isApiKeyRejectionResponse } from '../proxy-core/orchestration/failureVocabulary.js';
import { resolveVersionedModelsUrl } from './platforms/standardApiProvider.js';
import { requireSiteApiBaseUrl } from './siteApiEndpointService.js';
import { withSiteRecordProxyRequestInit } from './siteProxy.js';
import { CLAUDE_DEFAULT_ANTHROPIC_VERSION } from './oauth/claudeProvider.js';

const PROBE_TIMEOUT_MS = 5_000;

export const API_KEY_REJECTED_MESSAGE = 'API Key 无效';

function buildProbe(platform: string, baseUrl: string, apiKey: string): { url: string; headers: Record<string, string> } {
  if (platform === 'gemini') {
    const base = stripTrailingSlashes(baseUrl).replace(/\/openai$/i, '');
    const versioned = /\/v\d+(?:beta)?$/i.test(base) ? base : `${base}/v1beta`;
    return { url: `${versioned}/models`, headers: { 'x-goog-api-key': apiKey } };
  }
  const url = resolveVersionedModelsUrl(baseUrl);
  if (platform === 'claude') {
    return { url, headers: { 'x-api-key': apiKey, 'anthropic-version': CLAUDE_DEFAULT_ANTHROPIC_VERSION } };
  }
  return { url, headers: { Authorization: `Bearer ${apiKey}` } };
}

/**
 * 上游是否明确拒绝了这个 Key。
 *
 * 平台适配器读取模型失败时只返回空列表，分不清“Key 不对”和“没有模型列表接口”。
 * 这里单独看一次状态码：连不上、超时、接口不存在和防护页面都不算拒绝。
 * 账号代理由调用方的 withAccountProxyOverride 决定。
 */
export async function isApiKeyRejected(site: typeof schema.sites.$inferSelect, apiKey: string, baseUrl?: string): Promise<boolean> {
  try {
    const { url, headers } = buildProbe(site.platform.trim().toLowerCase(), baseUrl ?? await requireSiteApiBaseUrl(site), apiKey);
    const response = await fetch(url, withSiteRecordProxyRequestInit(site, {
      headers,
      signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
    }));
    const body = await response.text();
    if ((response.headers?.get('content-type') ?? '').toLowerCase().includes('text/html')) return false;
    return isApiKeyRejectionResponse(response.status, body);
  } catch {
    return false;
  }
}
