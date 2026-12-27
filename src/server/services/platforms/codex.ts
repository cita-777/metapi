import { detectPlatformByUrlHint } from '../../../shared/platformIdentity.js';
import { stripTrailingSlashes } from '../../../shared/urlNormalization.js';
import { CODEX_CLIENT_VERSION } from '../../shared/codexClientIdentity.js';
import { isRecord } from '../../shared/values.js';
import { assertModelResponseSuccess } from './modelPages.js';
import { StandardApiProviderAdapterBase, resolveVersionedModelsUrl } from './standardApiProvider.js';

export function buildCodexModelsEndpoint(baseUrl: string): string {
  return `${stripTrailingSlashes(baseUrl)}/models?client_version=${encodeURIComponent(CODEX_CLIENT_VERSION)}`;
}

/** 普通兼容接口和订阅发现都可能返回 slug、id 或字符串列表。 */
export function extractCodexModelIds(payload: unknown): string[] {
  assertModelResponseSuccess(payload);
  const record = isRecord(payload) ? payload : {};
  const models = [payload, record.models, record.data, record.items].find(Array.isArray);
  if (!models) return [];
  return models.flatMap((item) => {
    if (typeof item === 'string') return [item];
    if (!isRecord(item)) return [];
    const name = [item.id, item.slug, item.model].find((value) => typeof value === 'string' && value.trim());
    return typeof name === 'string' ? [name] : [];
  });
}

export class CodexAdapter extends StandardApiProviderAdapterBase {
  readonly platformName = 'codex';
  protected override loginUnsupportedMessage = 'Codex 请使用 OAuth 授权登录';
  protected override checkinUnsupportedMessage = 'Codex OAuth 连接不支持签到';

  async detect(url: string): Promise<boolean> {
    return detectPlatformByUrlHint(url) === this.platformName;
  }

  async getModels(baseUrl: string, token: string, _platformUserId?: number, contextSourceScope?: string): Promise<string[]> {
    // 内置订阅通过 platformDiscoveryRegistry 发现模型，自建站点使用用户提供的 API Key。
    if (await this.detect(baseUrl)) return [];
    return this.fetchModelsFromStandardEndpoint({
      baseUrl,
      headers: { Authorization: `Bearer ${token}` },
      contextSourceScope,
      resolveUrl: (base) => /\/backend-api\/codex$/i.test(base) ? buildCodexModelsEndpoint(base) : resolveVersionedModelsUrl(base),
      mapResponse: extractCodexModelIds,
    });
  }
}
