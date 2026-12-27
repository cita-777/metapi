import { isRecord, asTrimmedString } from '../../shared/values.js';
import type { SiteProxyConfigLike } from '../siteProxy.js';
import { collectModelPages } from './modelPages.js';
import { detectPlatformByUrlHint } from '../../../shared/platformIdentity.js';
import { resolveGeminiModelsUrl } from '../../transformers/gemini/generate-content/urlResolver.js';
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
    site: SiteProxyConfigLike = {},
  ): Promise<string[]> {
    const normalizedBase = normalizePlatformBaseUrl(baseUrl);
    const readOpenAiModels = (compatBase: string) => this.fetchModelsFromStandardEndpoint({
      baseUrl: compatBase,
      site,
      headers: { Authorization: `Bearer ${apiToken}` },
      resolveUrl: resolveGeminiOpenAiModelsUrl,
      contextSourceScope,
    });

    if (isOpenAiCompatGeminiBase(normalizedBase)) {
      const openAiModels = await readOpenAiModels(normalizedBase);
      if (openAiModels.length > 0) return normalizeModelList(openAiModels);
    }

    const nativeUrl = resolveGeminiModelsUrl(normalizedBase, 'v1beta');
    const read = (url: string) => this.fetchJson<unknown>(url, { headers: { 'x-goog-api-key': apiToken } }, site);
    const first = await read(nativeUrl).catch(() => null);
    const payload = await collectModelPages(nativeUrl, first, 'pageToken', read);
    if (isRecord(payload) && Array.isArray(payload.models)) {
      const models = payload.models.map((row) => isRecord(row) ? asTrimmedString(row.name) : '').filter(Boolean);
      if (models.length > 0) return normalizeModelList(models);
    }

    if (!isOpenAiCompatGeminiBase(normalizedBase)) {
      const openAiModels = await readOpenAiModels(
        /\/v\d+(?:beta)?$/i.test(normalizedBase) ? `${normalizedBase}/openai` : `${normalizedBase}/v1beta/openai`,
      );
      if (openAiModels.length > 0) return normalizeModelList(openAiModels);
    }

    return [];
  }
}
