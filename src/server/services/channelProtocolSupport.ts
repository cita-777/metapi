import { config } from '../config.js';
import { normalizePlatformAlias } from '../../shared/platformIdentity.js';
import type { ConversationProtocol } from '../../shared/proxyLogMeta.js';
import type { UpstreamEndpoint } from '../proxy-core/orchestration/upstreamRequest.js';
import { resolveConversationFileEndpointCapability } from '../proxy-core/capabilities/conversationFileCapabilities.js';
import { getAccountEndpointEvidence } from './upstreamEndpointRuntimeMemory.js';
import type { ProtocolRequestConstraints, ProtocolRoutingMode } from './downstreamPolicyTypes.js';

/** 对话入口统一在请求开始时读取一次。 */
export function readProtocolRoutingMode(): ProtocolRoutingMode {
  return config.protocolRoutingMode;
}

export type ProtocolSupport = 'supported' | 'unsupported' | 'unknown';
export { conversationProtocols } from '../../shared/tokenRouteContract.js';

type PlatformEndpoints = {
  order: UpstreamEndpoint[];
  protocols?: ConversationProtocol[];
  publicGeminiModelList?: boolean;
};

// order 是构造器的候选顺序。只有提供方明确的协议约束才能单独作为能力依据。
const platformEndpoints = new Map<string, PlatformEndpoints>([
  ['codex', { order: ['responses'], protocols: ['responses'] }],
  ['claude', { order: ['messages'], protocols: ['messages'] }],
  ['antigravity', { order: ['messages'], protocols: ['gemini'] }],
  ['gemini', { order: ['chat'], protocols: ['gemini', 'chat'], publicGeminiModelList: true }],
  ['openai', { order: ['responses', 'chat', 'messages'] }],
]);

export function getPlatformEndpointOrder(platform: string): UpstreamEndpoint[] | undefined {
  return platformEndpoints.get(platform)?.order.slice();
}

export function isDirectGeminiFamilyPlatform(platform: string): boolean {
  return platformEndpoints.get(platform.trim().toLowerCase())?.protocols?.includes('gemini') === true;
}

export function supportsPublicGeminiModelList(platform: string): boolean {
  return platformEndpoints.get(normalizePlatformAlias(platform))?.publicGeminiModelList === true;
}

export function concreteEndpoint(value: string): UpstreamEndpoint | undefined {
  const raw = value.toLowerCase();
  if (raw.includes('/v1/messages') || raw === 'messages') return 'messages';
  if (raw.includes('/v1/responses') || raw === 'responses') return 'responses';
  if (raw.includes('/v1/chat/completions') || ['chat', 'chat_completions', 'completions'].includes(raw)) return 'chat';
}

export function readChannelProtocolEvidence(
  input: { siteId: number; accountId: number; identityRevision: number; modelName: string },
  protocol: ConversationProtocol,
): ProtocolSupport {
  if (protocol === 'gemini') return 'unknown';
  return getAccountEndpointEvidence({ ...input, endpoint: protocol });
}

export function channelProtocolSupport(input: {
  platform: string;
  supportedEndpointTypes?: readonly string[];
  runtime?: ProtocolSupport;
}, protocol: ConversationProtocol, request?: ProtocolRequestConstraints): ProtocolSupport {
  const platform = normalizePlatformAlias(input.platform);
  const declared = platformEndpoints.get(platform)?.protocols;
  if (declared && !declared.includes(protocol)) return 'unsupported';
  // Gemini 的 Chat 工具历史会改发 generateContent。孤立的工具结果依赖 Responses 前文。
  if (protocol === 'chat' && platform === 'gemini' && request?.hasAssistantToolCallHistory) return 'unsupported';
  if (protocol === 'messages' && request?.wantsContinuationAwareResponses) return 'unsupported';
  if (protocol !== 'gemini' && request?.hasRemoteDocumentUrl
    && !resolveConversationFileEndpointCapability({ sitePlatform: platform, endpoint: protocol }).preservesRemoteDocumentUrl) {
    return 'unsupported';
  }
  if (input.runtime && input.runtime !== 'unknown') return input.runtime;
  const endpoints = input.supportedEndpointTypes?.flatMap((value) => {
    const raw = value.trim().toLowerCase();
    if (raw === 'gemini' || raw.endsWith('generatecontent')) return ['gemini'];
    return concreteEndpoint(raw) ?? [];
  });
  if (endpoints?.length) return endpoints.includes(protocol) ? 'supported' : 'unsupported';
  return declared ? 'supported' : 'unknown';
}
