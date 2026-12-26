import { isRecord, asTrimmedString } from '../../shared/values.js';
import { collectModelPages } from './modelPages.js';
import { detectPlatformByUrlHint } from '../../../shared/platformIdentity.js';
import { StandardApiProviderAdapterBase, normalizePlatformBaseUrl } from './standardApiProvider.js';

function stripModelPrefix(name: string): string {
  const trimmed = name.trim();
  if (!trimmed) return '';
  return trimmed.replace(/^models\//i, '');
}

function normalizeModelList(models: string[]): string[] {
  const deduped = new Set<string>();
  for (const model of models) {
    const normalized = stripModelPrefix(model);
    if (normalized) deduped.add(normalized);
  }
  return Array.from(deduped);
}

function isOpenAiCompatGeminiBase(baseUrl: string): boolean {
  return /\/openai(?:\/|$)/i.test(baseUrl);
}

function resolveGeminiOpenAiModelsUrl(baseUrl: string): string {
  const normalized = normalizePlatformBaseUrl(baseUrl);
  if (/\/models$/i.test(normalized)) return normalized;
  return `${normalized}/models`;
}

function resolveGeminiNativeModelsUrl(baseUrl: string, apiToken: string): string {
  const normalized = normalizePlatformBaseUrl(baseUrl);
  const withVersion = /\/v\d+(?:beta)?(?:\/|$)/i.test(normalized)
    ? normalized
    : `${normalized}/v1beta`;
  const listBase = /\/models$/i.test(withVersion)
    ? withVersion
    : `${withVersion}/models`;
  const separator = listBase.includes('?') ? '&' : '?';
  return `${listBase}${separator}key=${encodeURIComponent(apiToken)}`;
}

export class GeminiAdapter extends StandardApiProviderAdapterBase {
  readonly platformName: string = 'gemini';

  async detect(url: string): Promise<boolean> {
    return detectPlatformByUrlHint(url) === this.platformName;
  }

  async getModels(
    baseUrl: string,
    apiToken: string,
    _platformUserId?: number,
    contextSourceScope?: string,
  ): Promise<string[]> {
    const normalizedBase = normalizePlatformBaseUrl(baseUrl);

    if (isOpenAiCompatGeminiBase(normalizedBase)) {
      const openAiModels = await this.fetchModelsFromStandardEndpoint({
        baseUrl: normalizedBase,
        headers: { Authorization: `Bearer ${apiToken}` },
        resolveUrl: resolveGeminiOpenAiModelsUrl,
        contextSourceScope,
      });
      if (openAiModels.length > 0) return normalizeModelList(openAiModels);
    }

    const nativeUrl = resolveGeminiNativeModelsUrl(normalizedBase, apiToken);
    const read = (url: string) => this.fetchJson<unknown>(url);
    const first = await read(nativeUrl).catch(() => null);
    const payload = await collectModelPages(nativeUrl, first, 'pageToken', read);
    if (isRecord(payload) && Array.isArray(payload.models)) {
      const models = payload.models.map((row) => isRecord(row) ? asTrimmedString(row.name) : '').filter(Boolean);
      if (models.length > 0) return normalizeModelList(models);
    }

    if (!isOpenAiCompatGeminiBase(normalizedBase)) {
      const openAiModels = await this.fetchModelsFromStandardEndpoint({
        baseUrl: /\/v\d+(?:beta)?$/i.test(normalizedBase) ? `${normalizedBase}/openai` : `${normalizedBase}/v1beta/openai`,
        resolveUrl: resolveGeminiOpenAiModelsUrl,
        headers: { Authorization: `Bearer ${apiToken}` },
        contextSourceScope,
      });
      if (openAiModels.length > 0) return normalizeModelList(openAiModels);
    }

    return [];
  }
}
