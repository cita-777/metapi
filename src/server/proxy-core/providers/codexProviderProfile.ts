import { getInputHeader } from '../../shared/headers.js';
import type { PreparedProviderRequest, PrepareProviderRequestInput, ProviderProfile } from './types.js';
import { config } from '../../config.js';
import { buildCodexRuntimeHeaders } from './headerUtils.js';

export const codexProviderProfile: ProviderProfile = {
  id: 'codex',
  prepareRequest(input: PrepareProviderRequestInput): PreparedProviderRequest {
    const isCodexOauth = input.oauthProvider?.trim().toLowerCase() === 'codex';
    const websocketTransport = input.responsesWebsocketTransport === true;
    const configuredUserAgent = isCodexOauth ? config.codexHeaderDefaults.userAgent : '';
    const configuredBetaFeatures = (
      isCodexOauth && websocketTransport
        ? config.codexHeaderDefaults.betaFeatures
        : ''
    );
    const headers = buildCodexRuntimeHeaders({
      baseHeaders: input.baseHeaders,
      providerHeaders: input.providerHeaders,
      stream: input.stream,
      explicitSessionId: input.codexExplicitSessionId,
      continuityKey: input.codexSessionCacheKey,
      userAgentOverride: configuredUserAgent || null,
      codexBetaFeatures: getInputHeader(input.baseHeaders, 'x-codex-beta-features') || configuredBetaFeatures,
      codexTurnState: getInputHeader(input.baseHeaders, 'x-codex-turn-state'),
      codexTurnMetadata: getInputHeader(input.baseHeaders, 'x-codex-turn-metadata'),
      timingMetrics: getInputHeader(input.baseHeaders, 'x-responsesapi-include-timing-metrics'),
      openAiBeta: getInputHeader(input.baseHeaders, 'openai-beta')
        || (websocketTransport ? config.codexResponsesWebsocketBeta : null),
    });

    return {
      path: '/responses',
      headers,
      body: input.body,
      runtime: {
        executor: 'codex',
        modelName: input.modelName,
        stream: input.stream,
        oauthProjectId: input.oauthProjectId?.trim() || null,
      },
    };
  },
};
