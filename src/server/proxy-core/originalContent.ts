import { classifyProxyEndpoint } from '../../shared/proxyLogMeta.js';
import { normalizePlatformAlias } from '../../shared/platformIdentity.js';
import { getOauthInfoFromAccount } from '../services/oauth/oauthAccount.js';
import { getInputHeader } from '../shared/headers.js';
import { hasOauthProvider, isApiKeyConnection } from '../services/accountExtraConfig.js';

export type OriginalContentSource = {
  account: { extraConfig: string | null; accessToken: string | null; oauthProvider?: string | null };
  site: { preserveOriginalContent?: boolean };
};

export function usesPlainApiKey({ account }: OriginalContentSource) {
  return !hasOauthProvider(account) && isApiKeyConnection(account);
}

export function matchingCodexAccount(selected: OriginalContentSource & { site: { platform: string } }, headers: Record<string, unknown>) {
  if (!selected.site.preserveOriginalContent || selected.site.platform !== 'codex') return;
  const oauth = getOauthInfoFromAccount(selected.account);
  if (oauth?.provider === 'codex' && oauth.accountId && oauth.accountId === getInputHeader(headers, 'chatgpt-account-id')) {
    return oauth.accountId;
  }
}

// Sub2API 的公开 Responses 接口接受客户端的 stream、store。订阅执行器和转换请求仍按原策略构造。
export function preservesSub2ApiResponses(selected: OriginalContentSource & { site: { platform: string } }) {
  return selected.site.preserveOriginalContent && normalizePlatformAlias(selected.site.platform) === 'sub2api'
    && usesPlainApiKey(selected);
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
