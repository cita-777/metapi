import { detectPlatformByUrlHint } from '../../../shared/platformIdentity.js';
import { stripTrailingSlashes } from '../../../shared/urlNormalization.js';
import { StandardApiProviderAdapterBase } from './standardApiProvider.js';
import { CLAUDE_DEFAULT_ANTHROPIC_VERSION } from '../oauth/claudeProvider.js';

function resolveOpenAiCompatibleBaseUrl(baseUrl: string): string | null {
  const normalized = stripTrailingSlashes(baseUrl.trim());
  const match = normalized.match(/^(.*)\/anthropic$/i);
  return match?.[1] || null;
}

export class ClaudeAdapter extends StandardApiProviderAdapterBase {
  readonly platformName = 'claude';

  async detect(url: string): Promise<boolean> {
    return detectPlatformByUrlHint(url) === this.platformName;
  }

  async getModels(baseUrl: string, apiToken: string, _platformUserId?: number, contextSourceScope?: string): Promise<string[]> {
    const openAiCompatibleBaseUrl = resolveOpenAiCompatibleBaseUrl(baseUrl);
    try {
      const claudeModels = await this.fetchModelsFromStandardEndpoint({
        baseUrl,
        cursor: 'after_id',
        headers: {
          'x-api-key': apiToken,
          'anthropic-version': CLAUDE_DEFAULT_ANTHROPIC_VERSION,
        },
        contextSourceScope,
      });
      if (claudeModels.length > 0) return claudeModels;
    } catch (error) {
      if (!openAiCompatibleBaseUrl) throw error;
    }

    if (!openAiCompatibleBaseUrl) return [];

    return this.fetchModelsFromStandardEndpoint({
      contextSourceScope,
      baseUrl: openAiCompatibleBaseUrl,
      headers: { Authorization: `Bearer ${apiToken}` },
    });
  }
}
