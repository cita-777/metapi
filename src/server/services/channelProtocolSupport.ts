import { normalizePlatformAlias } from '../../shared/platformIdentity.js';
import type { ConversationProtocol } from '../../shared/proxyLogMeta.js';
import type { UpstreamEndpoint } from '../proxy-core/orchestration/upstreamRequest.js';
import { getAccountEndpointEvidence } from './upstreamEndpointRuntimeMemory.js';

export type ProtocolSupport = 'supported' | 'unsupported' | 'unknown';
export const conversationProtocols = ['chat', 'messages', 'responses', 'gemini'] as const;

type PlatformEndpoints = {
  order: UpstreamEndpoint[];
  protocols?: ConversationProtocol[];
};

// order 是构造器的候选顺序。只有提供方明确的协议约束才能单独作为能力依据。
const platformEndpoints = new Map<string, PlatformEndpoints>([
  ['codex', { order: ['responses'], protocols: ['responses'] }],
  ['claude', { order: ['messages'], protocols: ['messages'] }],
  ['antigravity', { order: ['messages'], protocols: ['gemini'] }],
  ['gemini', { order: ['chat'], protocols: ['gemini', 'chat'] }],
  ['openai', { order: ['responses', 'chat', 'messages'] }],
]);

export function getPlatformEndpointOrder(platform: string): UpstreamEndpoint[] | undefined {
  return platformEndpoints.get(platform)?.order.slice();
}

export function isDirectGeminiFamilyPlatform(platform: string): boolean {
  return platformEndpoints.get(platform.trim().toLowerCase())?.protocols?.includes('gemini') === true;
}

export function concreteEndpoint(value: string): UpstreamEndpoint | undefined {
  const raw = value.toLowerCase();
  if (raw.includes('/v1/messages') || raw === 'messages') return 'messages';
  if (raw.includes('/v1/responses') || raw === 'responses') return 'responses';
  if (raw.includes('/v1/chat/completions') || ['chat', 'chat_completions', 'completions'].includes(raw)) return 'chat';
}

export function readChannelProtocolEvidence(
  input: { siteId: number; accountId: number; modelName: string },
  protocol: ConversationProtocol,
): ProtocolSupport {
  if (protocol === 'gemini') return 'unknown';
  return getAccountEndpointEvidence({
    ...input,
    downstreamFormat: protocol === 'chat' ? 'openai' : protocol === 'messages' ? 'claude' : 'responses',
    endpoint: protocol,
  });
}

export function channelProtocolSupport(input: {
  platform: string;
  supportedEndpointTypes?: readonly string[];
  runtime?: ProtocolSupport;
}, protocol: ConversationProtocol): ProtocolSupport {
  const declared = platformEndpoints.get(normalizePlatformAlias(input.platform))?.protocols;
  if (declared && !declared.includes(protocol)) return 'unsupported';
  if (input.runtime && input.runtime !== 'unknown') return input.runtime;
  const endpoints = input.supportedEndpointTypes?.flatMap((value) => {
    const raw = value.trim().toLowerCase();
    if (raw === 'gemini' || raw.endsWith('generatecontent')) return ['gemini'];
    return concreteEndpoint(raw) ?? [];
  });
  if (endpoints?.length) return endpoints.includes(protocol) ? 'supported' : 'unsupported';
  return declared ? 'supported' : 'unknown';
}
