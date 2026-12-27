import { resolveOfficialBalanceProvider } from '../../../shared/officialBalance.js';
import type { SiteProxyConfigLike } from '../siteProxy.js';
import { readOfficialBalance } from './officialBalance.js';
import { collectModelPages, type ModelPageCursor } from './modelPages.js';
import { isRecord } from '../../shared/values.js';
import { stripTrailingSlashes } from '../../../shared/urlNormalization.js';
import {
  BasePlatformAdapter,
  emptyBalance,
  type BalanceInfo,
  type CheckinResult,
  type UserInfo,
} from './base.js';
import {
  buildEndpointModelContextLengthScope,
  extractContextLengthsFromPayload,
  setModelContextLengths,
} from '../modelContextLengthCache.js';

type FetchModelsOptions = {
  baseUrl: string;
  site?: SiteProxyConfigLike;
  headers?: Record<string, string>;
  resolveUrl?: (normalizedBaseUrl: string) => string;
  cursor?: ModelPageCursor;
  mapResponse?: (payload: unknown) => unknown[];
  contextSourceScope?: string;
};

export { stripTrailingSlashes as normalizePlatformBaseUrl };

export function resolveVersionedModelsUrl(baseUrl: string): string {
  const normalized = stripTrailingSlashes(baseUrl);
  if (/\/v\d+(?:\.\d+)?(?:beta)?$/i.test(normalized)) {
    return `${normalized}/models`;
  }
  return `${normalized}/v1/models`;
}

export abstract class StandardApiProviderAdapterBase extends BasePlatformAdapter {
  protected loginUnsupportedMessage = '该平台不支持账号密码登录';
  protected checkinUnsupportedMessage = '该平台不支持签到';

  override async login(_baseUrl: string, _username: string, _password: string) {
    return {
      success: false as const,
      message: this.loginUnsupportedMessage,
    };
  }

  override async getUserInfo(_baseUrl: string, _accessToken: string): Promise<UserInfo | null> {
    return null;
  }

  override async checkin(_baseUrl: string, _accessToken: string): Promise<CheckinResult> {
    return {
      success: false,
      message: this.checkinUnsupportedMessage,
    };
  }

  override async getBalance(baseUrl: string, apiKey: string, _platformUserId?: number, site?: SiteProxyConfigLike): Promise<BalanceInfo> {
    const provider = resolveOfficialBalanceProvider(this.platformName, baseUrl);
    return provider ? readOfficialBalance(provider, apiKey, site) : emptyBalance();
  }

  protected async fetchModelsFromStandardEndpoint(options: FetchModelsOptions): Promise<string[]> {
    const normalizedBaseUrl = stripTrailingSlashes(options.baseUrl);
    const url = options.resolveUrl
      ? options.resolveUrl(normalizedBaseUrl)
      : resolveVersionedModelsUrl(normalizedBaseUrl);

    const read = (endpoint: string) => this.fetchJson<unknown>(endpoint, { headers: options.headers }, options.site);
    let first: unknown;
    try {
      first = await read(url);
    } catch {
      return [];
    }

    const payload = await collectModelPages(url, first, options.cursor ?? 'after', read);
    const rows = options.mapResponse
      ? options.mapResponse(payload)
      : isRecord(payload) && Array.isArray(payload.data)
        ? payload.data.map((item) => isRecord(item) ? item.id : undefined)
        : null;
    if (!Array.isArray(rows)) {
      throw new Error('上游返回的模型列表格式无效');
    }

    // Cache metadata only after confirming the upstream payload is valid.
    const contextLengths = extractContextLengthsFromPayload(payload);
    setModelContextLengths(
      contextLengths,
      options.contextSourceScope || buildEndpointModelContextLengthScope(normalizedBaseUrl),
    );

    return [...new Set(rows
      .map((item) => (typeof item === 'string' ? item.trim() : ''))
      .filter((item) => item.length > 0))];
  }
}
