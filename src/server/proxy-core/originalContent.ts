import { classifyProxyEndpoint } from '../../shared/proxyLogMeta.js';
import { hasOauthProvider, isApiKeyConnection } from '../services/accountExtraConfig.js';

export type OriginalContentSource = {
  account: { extraConfig: string | null; accessToken: string | null; oauthProvider?: string | null };
  site: { preserveOriginalContent?: boolean };
};

export function usesPlainApiKey({ account }: OriginalContentSource) {
  return !hasOauthProvider(account) && isApiKeyConnection(account);
}

// 候选名称不代表实际路径。计数、压缩上下文和生成动作也要一致。
export function matchingConversationEndpoint(downstreamPath: string, upstreamPath: string) {
  const downstream = classifyProxyEndpoint(downstreamPath);
  const upstream = classifyProxyEndpoint(upstreamPath);
  if (!upstream || downstream?.protocol !== upstream.protocol
    || (upstream.protocol !== 'chat' && upstream.protocol !== 'messages'
      && upstream.protocol !== 'responses' && upstream.protocol !== 'gemini')
    || downstreamPath.startsWith('/v1internal:') || upstreamPath.startsWith('/v1internal:')
    || (upstream.protocol === 'gemini' && downstream.endpoint !== upstream.endpoint)
    || downstream.endpoint.endsWith('/compact') !== upstream.endpoint.endsWith('/compact')
    || downstream.endpoint.endsWith('/count_tokens') !== upstream.endpoint.endsWith('/count_tokens')) {
    return null;
  }
  return { endpoint: upstream.endpoint, protocol: upstream.protocol } as const;
}
