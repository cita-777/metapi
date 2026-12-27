import { concreteEndpoint, getPlatformEndpointOrder, type ProtocolSupport } from './channelProtocolSupport.js';
import type { ProtocolRouting } from './downstreamPolicyTypes.js';
import { normalizePlatformAlias } from '../../shared/platformIdentity.js';
import {
  rankConversationFileEndpoints,
  type ConversationFileInputSummary,
} from '../proxy-core/capabilities/conversationFileCapabilities.js';
import type { UpstreamEndpoint } from '../proxy-core/orchestration/upstreamRequest.js';
import { getAdapter } from './platforms/index.js';
import { fetchModelPricingCatalog, getCachedModelEndpointTypes, type EstimateProxyCostInput } from './modelPricingService.js';
import {
  applyUpstreamEndpointRuntimePreference,
  buildEndpointCapabilityProfile,
} from './upstreamEndpointRuntimeMemory.js';
import type { DownstreamFormat } from '../transformers/shared/normalized.js';

export type EndpointPreference = DownstreamFormat | 'responses';
export type EndpointDerivationHints = {
  protocolRouting?: ProtocolRouting;
  protocolSupport?: ProtocolSupport;
  oauthProvider?: string | null;
  requestKind?: 'default' | 'responses-compact' | 'claude-count-tokens';
  requiresNativeResponsesFileUrl?: boolean;
};

type ChannelContext = {
  site: {
    id: number;
    url: string;
    platform: string;
    apiKey?: string | null;
  };
  account: EstimateProxyCostInput['account'];
};

function normalizeEndpointTypes(value: string): UpstreamEndpoint[] {
  const raw = value.trim().toLowerCase();
  if (!raw) return [];

  const normalized = new Set<UpstreamEndpoint>();

  if (
    raw.includes('/v1/messages')
    || raw === 'messages'
    || raw.includes('anthropic')
    || raw.includes('claude')
  ) {
    normalized.add('messages');
  }

  if (
    raw.includes('/v1/responses')
    || raw === 'responses'
    || raw.includes('response')
  ) {
    normalized.add('responses');
  }

  if (
    raw.includes('/v1/chat/completions')
    || raw.includes('chat/completions')
    || raw === 'chat'
    || raw === 'chat_completions'
    || raw === 'completions'
    || raw.includes('chat')
  ) {
    normalized.add('chat');
  }

  if (raw === 'openai' || raw.includes('openai')) {
    normalized.add('chat');
    normalized.add('responses');
  }

  return Array.from(normalized);
}

function preferredEndpointOrder(
  downstreamFormat: EndpointPreference,
  sitePlatform?: string,
  preferMessagesForClaudeModel = false,
  hints?: EndpointDerivationHints,
): UpstreamEndpoint[] {
  const platform = normalizePlatformAlias(sitePlatform);
  const oauthProvider = hints?.oauthProvider?.trim().toLowerCase();

  if (hints?.requestKind === 'responses-compact') {
    return ['responses'];
  }

  const declared = getPlatformEndpointOrder(platform);
  if (declared) return declared;

  if (downstreamFormat === 'responses') {
    if (preferMessagesForClaudeModel) {
      return ['messages', 'chat', 'responses'];
    }
    return ['responses', 'chat', 'messages'];
  }

  if (downstreamFormat === 'claude') {
    return ['messages', 'chat', 'responses'];
  }

  if (downstreamFormat === 'openai' && preferMessagesForClaudeModel) {
    return ['messages', 'chat', 'responses'];
  }

  const base = ['chat', 'messages', 'responses'] as UpstreamEndpoint[];
  if (oauthProvider === 'codex' && base.includes('responses')) {
    return ['responses', ...base.filter((endpoint) => endpoint !== 'responses')];
  }

  return base;
}

export async function resolveUpstreamEndpointCandidates(
  context: ChannelContext,
  modelName: string,
  downstreamFormat: EndpointPreference,
  requestedModelHint?: string,
  requestCapabilities?: {
    hasNonImageFileInput?: boolean;
    conversationFileSummary?: ConversationFileInputSummary;
    wantsNativeResponsesReasoning?: boolean;
    wantsContinuationAwareResponses?: boolean;
  },
  hints?: EndpointDerivationHints,
): Promise<UpstreamEndpoint[]> {
  const sitePlatform = normalizePlatformAlias(context.site.platform);
  if (hints?.requestKind === 'responses-compact') {
    return ['responses'];
  }
  if (hints?.requiresNativeResponsesFileUrl && sitePlatform !== 'claude') return ['responses'];

  const capabilityProfile = buildEndpointCapabilityProfile({
    modelName,
    requestedModelHint,
    requestCapabilities,
  });
  const preferMessagesForClaudeModel = capabilityProfile.preferMessagesForClaudeModel;
  const hasNonImageFileInput = capabilityProfile.hasNonImageFileInput;
  const wantsNativeResponsesReasoning = capabilityProfile.wantsNativeResponsesReasoning;
  const wantsContinuationAwareResponses = capabilityProfile.wantsContinuationAwareResponses;
  const applyRuntimePreference = (candidates: UpstreamEndpoint[]) => (
    applyUpstreamEndpointRuntimePreference(candidates, {
      siteId: context.site.id,
      downstreamFormat,
      capabilityProfile,
    })
  );
  const finalizeCandidates = (candidates: UpstreamEndpoint[]): UpstreamEndpoint[] => {
    const preferredCandidates = applyRuntimePreference(candidates);
    const routing = hints?.protocolRouting;
    if (routing && routing.mode !== 'default') {
      // 只在请求能力允许的端点中调整。站点的历史偏好不能覆盖本账号已确认的协议。
      const { protocol } = routing;
      const compatible = protocol !== 'gemini' && candidates.includes(protocol)
        && !wantsContinuationAwareResponses && hints?.protocolSupport !== 'unsupported';
      if (routing.mode === 'strict') return compatible ? [protocol] : [];
      if (compatible && (hints?.protocolSupport === 'supported' || preferredCandidates.includes(protocol))) {
        if (hints?.requestKind === 'claude-count-tokens') return ['messages'];
        return [protocol, ...preferredCandidates.filter((endpoint) => endpoint !== protocol)];
      }
    }
    if (hints?.requestKind === 'claude-count-tokens') {
      return preferredCandidates.includes('messages') ? ['messages'] : ([] as UpstreamEndpoint[]);
    }
    return preferredCandidates;
  };
  const conversationFileSummary = requestCapabilities?.conversationFileSummary ?? {
    hasImage: false,
    hasAudio: false,
    hasDocument: hasNonImageFileInput,
    hasRemoteDocumentUrl: false,
  };

  const prefersNativeEndpoints = getAdapter(sitePlatform)?.prefersNativeEndpoints;
  const preferred = preferredEndpointOrder(
    downstreamFormat,
    sitePlatform,
    !prefersNativeEndpoints && preferMessagesForClaudeModel,
    hints,
  );
  const preferredWithCapabilities = hasNonImageFileInput
    ? (() => {
      if (sitePlatform === 'claude') return ['messages'] as UpstreamEndpoint[];
      if (sitePlatform === 'gemini') return ['responses', 'chat'] as UpstreamEndpoint[];
      if (sitePlatform === 'antigravity') return ['messages'] as UpstreamEndpoint[];
      if (sitePlatform === 'openai') return ['responses', 'chat', 'messages'] as UpstreamEndpoint[];
      return rankConversationFileEndpoints({
        sitePlatform,
        requestedOrder: preferMessagesForClaudeModel
          ? ['messages', 'responses', 'chat']
          : ['responses', 'messages', 'chat'],
        summary: conversationFileSummary,
        preferMessagesForClaudeModel,
      });
    })()
    : preferred;
  const prioritizedPreferredEndpoints: UpstreamEndpoint[] = (
    preferredWithCapabilities.includes('responses')
    && (
      wantsContinuationAwareResponses
      || (wantsNativeResponsesReasoning && preferMessagesForClaudeModel)
    )
  )
    ? [
      'responses',
      ...preferredWithCapabilities.filter((endpoint): endpoint is UpstreamEndpoint => endpoint !== 'responses'),
    ]
    : preferredWithCapabilities;
  const forceMessagesFirstForClaudeModel = (
    downstreamFormat === 'openai'
    && preferMessagesForClaudeModel
    && sitePlatform !== 'openai'
    && sitePlatform !== 'gemini'
    && sitePlatform !== 'antigravity'
  );

  if (prefersNativeEndpoints || hints?.protocolRouting?.mode === 'strict') {
    return finalizeCandidates(prioritizedPreferredEndpoints);
  }

  const pricingInput = {
    site: {
      id: context.site.id,
      url: context.site.url,
      platform: sitePlatform,
    },
    account: {
      id: context.account.id,
      identityRevision: context.account.identityRevision,
      accessToken: context.account.accessToken ?? null,
      apiToken: context.account.apiToken ?? null,
      extraConfig: context.account.extraConfig,
    },
    modelName,
    totalTokens: 0,
  };
  const supportedRaw = hints?.protocolRouting?.mode === 'prefer'
    ? getCachedModelEndpointTypes(pricingInput)
    : (await fetchModelPricingCatalog(pricingInput).catch((error) => {
      console.warn('[upstream-endpoint] 查询定价目录失败', error);
      return null;
    }))?.models.find((item) => item.modelName.toLowerCase() === modelName.toLowerCase())?.supportedEndpointTypes;
  if (!supportedRaw) return finalizeCandidates(prioritizedPreferredEndpoints);

  const shouldIgnoreCatalogOrderingForClaudeMessages = (
    preferMessagesForClaudeModel
    && (downstreamFormat !== 'responses' || sitePlatform !== 'openai')
  );
  if (shouldIgnoreCatalogOrderingForClaudeMessages) {
    return finalizeCandidates(prioritizedPreferredEndpoints);
  }

  const hasConcreteEndpointHint = supportedRaw.some((raw) => concreteEndpoint(raw) !== undefined);
  if (forceMessagesFirstForClaudeModel && !hasConcreteEndpointHint) {
    return finalizeCandidates(prioritizedPreferredEndpoints);
  }

  const supported = new Set<UpstreamEndpoint>();
  for (const endpoint of supportedRaw) {
    const normalizedList = normalizeEndpointTypes(endpoint);
    for (const normalized of normalizedList) {
      supported.add(normalized);
    }
  }

  if (supported.size === 0) return finalizeCandidates(prioritizedPreferredEndpoints);

  const firstSupported = prioritizedPreferredEndpoints.find((endpoint) => supported.has(endpoint));
  if (!firstSupported) return finalizeCandidates(prioritizedPreferredEndpoints);

  return finalizeCandidates([
    firstSupported,
    ...prioritizedPreferredEndpoints.filter((endpoint) => endpoint !== firstSupported),
  ]);
}
