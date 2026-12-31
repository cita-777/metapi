import { buildCodexModelsEndpoint, extractCodexModelIds } from './platforms/codex.js';
import { collectModelPages } from './platforms/modelPages.js';
import { extractAntigravityModelIds } from './platforms/antigravity.js';
import { stripTrailingSlashes } from '../../shared/urlNormalization.js';
import { fetch } from 'undici';
import { schema } from '../db/index.js';
import { withSiteRecordProxyRequestInit } from './siteProxy.js';
import { runWithSiteApiEndpointPool, SiteApiEndpointRequestError } from './siteApiEndpointService.js';
import { getOauthInfoFromAccount } from './oauth/oauthAccount.js';
import { CLAUDE_DEFAULT_ANTHROPIC_VERSION } from './oauth/claudeProvider.js';
import {
  ANTIGRAVITY_DAILY_UPSTREAM_BASE_URL,
  ANTIGRAVITY_MODELS_USER_AGENT,
  ANTIGRAVITY_SANDBOX_DAILY_UPSTREAM_BASE_URL,
  ANTIGRAVITY_UPSTREAM_BASE_URL,
} from './oauth/antigravityProvider.js';

type PlatformDiscoverySite = typeof schema.sites.$inferSelect;
type PlatformDiscoveryAccount = typeof schema.accounts.$inferSelect;

function normalizeDiscoveredModels(models: string[]): string[] {
  const normalizedModels: string[] = [];
  const seen = new Set<string>();

  for (const rawModel of models) {
    const modelName = rawModel.trim();
    if (!modelName) continue;

    const dedupeKey = modelName.toLowerCase();
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);
    normalizedModels.push(modelName);
  }

  return normalizedModels;
}

function extractClaudeModelIds(payload: unknown): string[] {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return [];
  const record = payload as { data?: unknown };
  if (!Array.isArray(record.data)) return [];

  return record.data.flatMap((item) => {
    if (!item || typeof item !== 'object' || Array.isArray(item)) return [];
    const value = item as { id?: unknown; name?: unknown };
    const id = typeof value.id === 'string'
      ? value.id.trim()
      : (typeof value.name === 'string' ? value.name.trim() : '');
    return id ? [id] : [];
  });
}

function buildAntigravityDiscoveryBaseUrls(siteUrl: string): string[] {
  const seen = new Set<string>();
  return [
    siteUrl,
    ANTIGRAVITY_UPSTREAM_BASE_URL,
    ANTIGRAVITY_DAILY_UPSTREAM_BASE_URL,
    ANTIGRAVITY_SANDBOX_DAILY_UPSTREAM_BASE_URL,
  ].flatMap((candidate) => {
    const normalized = stripTrailingSlashes(candidate);
    if (!normalized || seen.has(normalized)) return [];
    seen.add(normalized);
    return [normalized];
  });
}

export async function discoverCodexModelsFromCloud(input: {
  site: PlatformDiscoverySite;
  account: PlatformDiscoveryAccount;
  signal?: AbortSignal;
}): Promise<string[]> {
  const accessToken = input.account.accessToken.trim();
  if (!accessToken) {
    throw new Error('Codex OAuth 缺少访问令牌，请重新授权');
  }
  const oauth = getOauthInfoFromAccount(input.account);
  const headers: Record<string, string> = {
    Authorization: `Bearer ${accessToken}`,
    Accept: 'application/json',
    Originator: 'codex_cli_rs',
  };
  if (oauth?.accountId) {
    headers['Chatgpt-Account-Id'] = oauth.accountId;
  }

  return runWithSiteApiEndpointPool(input.site, async (target) => {
    const response = await fetch(
      buildCodexModelsEndpoint(target.baseUrl),
      withSiteRecordProxyRequestInit(input.site, { method: 'GET', headers, signal: input.signal }),
    ).catch(() => {
      if (input.signal?.aborted) throw new SiteApiEndpointRequestError('请求超时', { addressIndependent: true });
      throw new SiteApiEndpointRequestError('无法连接 Codex 模型目录，请检查此连接使用的代理', { status: 502 });
    });
    if (!response.ok) {
      void response.body?.cancel().catch(() => {});
      if (response.status === 401) throw new Error('Codex 模型目录鉴权失败（HTTP 401），请重新授权');
      if (response.status === 403) throw new Error('Codex 模型目录鉴权失败（HTTP 403），请检查账号权限');
      throw new Error(`Codex 模型目录返回异常（HTTP ${response.status}），请稍后重试`);
    }
    try {
      return normalizeDiscoveredModels(extractCodexModelIds(await response.json()));
    } catch {
      throw new Error('Codex 模型目录返回异常，请稍后重试');
    }
  });
}

export function isModelDiscoveryAuthFailure(message: string): boolean {
  return /http 401|unauthorized|unauthenticated/i.test(message);
}

// 地址池会持久化失败原因。仅保留 HTTP 状态和换新所需的鉴权信号，解析错误也不能带出正文。
async function readModelCatalog(response: Awaited<ReturnType<typeof fetch>>) {
  if (!response.ok) {
    const rejected = isModelDiscoveryAuthFailure(await response.text().catch(() => ''));
    throw new Error(`HTTP ${response.status}${rejected ? ' Unauthorized' : ''}`);
  }
  try {
    return await response.json();
  } catch {
    throw new Error('模型目录响应格式无效');
  }
}

export async function discoverClaudeModelsFromCloud(input: {
  site: PlatformDiscoverySite;
  account: PlatformDiscoveryAccount;
  signal?: AbortSignal;
}): Promise<string[]> {
  const accessToken = input.account.accessToken.trim();
  if (!accessToken) {
    throw new Error('Claude OAuth 缺少访问令牌，请重新授权');
  }
  const payload = await runWithSiteApiEndpointPool(input.site, async (target) => {
    const url = `${stripTrailingSlashes(target.baseUrl)}/v1/models`;
    const read = async (endpoint: string) => {
      const response = await fetch(endpoint, withSiteRecordProxyRequestInit(input.site, {
        method: 'GET',
        signal: input.signal,
        headers: {
          Authorization: `Bearer ${accessToken}`,
          Accept: 'application/json',
          'anthropic-version': CLAUDE_DEFAULT_ANTHROPIC_VERSION,
        },
      }));
      return readModelCatalog(response);
    };
    return collectModelPages(url, await read(url), 'after_id', read);
  });
  return normalizeDiscoveredModels(extractClaudeModelIds(payload));
}

export async function discoverAntigravityModelsFromCloud(input: {
  site: PlatformDiscoverySite;
  account: PlatformDiscoveryAccount;
  signal?: AbortSignal;
}): Promise<string[]> {
  const accessToken = input.account.accessToken.trim();
  if (!accessToken) {
    throw new Error('Antigravity OAuth 缺少访问令牌，请重新授权');
  }

  const oauth = getOauthInfoFromAccount(input.account);
  const projectId = (oauth?.projectId || '').trim();
  const requestBody = projectId ? { project: projectId } : {};
  return runWithSiteApiEndpointPool(input.site, async (target) => {
    let lastError: unknown;
    const selectedBaseUrl = stripTrailingSlashes(target.baseUrl) || ANTIGRAVITY_UPSTREAM_BASE_URL;
    const discoveryBaseUrls = target.endpointId
      ? [selectedBaseUrl]
      : buildAntigravityDiscoveryBaseUrls(selectedBaseUrl);

    for (const discoveryBaseUrl of discoveryBaseUrls) {
      try {
        const response = await fetch(
          `${discoveryBaseUrl}/v1internal:fetchAvailableModels`,
          withSiteRecordProxyRequestInit(input.site, {
            method: 'POST',
            signal: input.signal,
            headers: {
              Authorization: `Bearer ${accessToken}`,
              Accept: 'application/json',
              'Content-Type': 'application/json',
              'User-Agent': ANTIGRAVITY_MODELS_USER_AGENT,
            },
            body: JSON.stringify(requestBody),
          }),
        );
        const payload = await readModelCatalog(response);
        const models = normalizeDiscoveredModels(extractAntigravityModelIds(payload));
        if (models.length > 0) {
          return models;
        }
        lastError = new Error('未获取到可用模型');
      } catch (error) {
        if (input.signal?.aborted) throw new SiteApiEndpointRequestError('请求超时', { addressIndependent: true });
        lastError = error;
      }
    }

    throw lastError ?? new Error('未获取到可用模型');
  });
}
