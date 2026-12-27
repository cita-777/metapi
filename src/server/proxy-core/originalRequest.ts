import { isDeepStrictEqual } from 'node:util';
import type { FastifyRequest } from 'fastify';
import { classifyProxyEndpoint, type ProxyProtocol, type RequestBodyMode } from '../../shared/proxyLogMeta.js';
import { config } from '../config.js';
import { hasOauthProvider, isApiKeyConnection } from '../services/accountExtraConfig.js';
import { matchesPayloadRules } from '../services/payloadRules.js';
import { buildOriginalRequestHeaders } from '../services/upstreamRequestBuilder.js';
import { isRecord } from '../shared/values.js';
import { ensureCompactResponsesJsonAcceptHeader } from './capabilities/responsesCompact.js';
import type { ProxyRuntimeRequest } from './executors/types.js';
import { patchOriginalModel } from './originalModel.js';
import { originalRequestText } from './originalRequestCapture.js';

export type ProxyPost = Pick<ProxyRuntimeRequest, 'path' | 'body' | 'headers' | 'retryReason' | 'requestBody'>;

type PreservationCheck = {
  enabled: boolean;
  apiKey: boolean;
  downstreamPath: string;
  upstreamPath: string;
  retry: boolean;
  session: boolean;
  streamChanged: boolean;
  policy: boolean;
  files: boolean;
  source?: string;
  body: unknown;
  requestedModel: string;
  model: string;
};

type Decision =
  | { mode: Exclude<RequestBodyMode, 'original' | 'model'> | 'disabled' }
  | { mode: 'original' | 'model'; protocol: ProxyProtocol; text: string; body: Record<string, unknown> };

// 只比较本轮实际路径。候选名为 chat 时，最终地址也可能是原生 Gemini。
export function decideOriginalRequest(input: PreservationCheck): Decision {
  if (!input.enabled) return { mode: 'disabled' };
  if (input.retry) return { mode: 'retry' };
  if (!input.apiKey) return { mode: 'credentials' };
  if (input.session) return { mode: 'session' };
  const downstream = classifyProxyEndpoint(input.downstreamPath);
  const upstream = classifyProxyEndpoint(input.upstreamPath);
  if (!upstream || downstream?.protocol !== upstream.protocol
    || !['chat', 'messages', 'responses', 'gemini'].includes(upstream.protocol)
    || input.downstreamPath.startsWith('/v1internal:') || input.upstreamPath.startsWith('/v1internal:')
    || (upstream.protocol === 'gemini' && downstream.endpoint !== upstream.endpoint)
    || downstream.endpoint.endsWith('/compact') !== upstream.endpoint.endsWith('/compact')
    || downstream.endpoint.endsWith('/count_tokens') !== upstream.endpoint.endsWith('/count_tokens')) {
    return { mode: 'protocol' };
  }
  if (input.streamChanged) return { mode: 'stream' };
  if (input.policy) return { mode: 'policy' };
  if (input.files) return { mode: 'files' };
  if (!input.source || !isRecord(input.body)) return { mode: 'source' };
  const kind = upstream.protocol !== 'gemini' ? 'top' : upstream.endpoint === ':countTokens' ? 'count' : 'path';
  const patched = patchOriginalModel(input.source, input.body, input.model, kind);
  if (!patched) return { mode: 'source' };
  return {
    ...patched,
    protocol: upstream.protocol,
    mode: patched.text !== input.source || input.requestedModel !== input.model ? 'model' : 'original',
  };
}

type OriginalContext = {
  request: FastifyRequest;
  downstreamPath: string;
  requestedModel: string;
  model: string;
  selected: {
    account: { extraConfig: string | null; accessToken: string | null; oauthProvider?: string | null };
    site: { id: number; platform: string; preserveOriginalContent?: boolean };
    tokenValue: string;
  };
  files?: boolean;
  policy?: boolean;
  session?: boolean;
  streamChanged?: boolean;
};

export function isOriginalRequestApiKey(account: OriginalContext['selected']['account']) {
  return !hasOauthProvider(account) && isApiKeyConnection(account);
}

// 按本次请求对象关联，克隆、兼容重试和另一通道不能继承字节。
const prepared = new WeakMap<ProxyPost, {
  text: string;
  path: string;
  body: ProxyPost['body'];
  headers: ProxyPost['headers'];
}>();

export function prepareOriginalRequest<T extends ProxyPost>(normal: T, input: OriginalContext): T {
  const { selected, request, downstreamPath, model, requestedModel } = input;
  const { site, account } = selected;
  if (!site.preserveOriginalContent || normal.retryReason === 'oauth_refresh') return normal;
  const decision = decideOriginalRequest({
    enabled: site.preserveOriginalContent,
    apiKey: isOriginalRequestApiKey(account),
    downstreamPath, upstreamPath: normal.path, requestedModel, model,
    retry: !!normal.retryReason,
    session: !!input.session,
    streamChanged: !!input.streamChanged,
    policy: !!input.policy || matchesPayloadRules({
      rules: config.payloadRules, protocol: site.platform, siteId: site.id, modelName: model, requestedModel,
    }),
    files: !!input.files,
    source: originalRequestText(request),
    body: request.body,
  });
  if (!('text' in decision)) {
    return decision.mode === 'disabled' ? normal : { ...normal, requestBody: decision.mode };
  }
  const { protocol } = decision;
  let path = normal.path;
  let headers = buildOriginalRequestHeaders(request.headers, protocol, selected.tokenValue);
  if (protocol === 'messages') {
    const beta = (request.query as Record<string, unknown>).beta;
    path = path.split('?', 1)[0] + (beta === 'true' || beta === 'false' ? '?beta=' + beta : '');
  } else if (protocol === 'responses' && downstreamPath.endsWith('/compact')) {
    headers = ensureCompactResponsesJsonAcceptHeader(headers, { sitePlatform: site.platform });
  }
  const attempt = {
    ...normal, path, headers, body: decision.body, requestBody: decision.mode,
  };
  prepared.set(attempt, { text: decision.text, path, body: attempt.body, headers: { ...attempt.headers } });
  return attempt;
}

export function serializeProxyRequest(attempt: ProxyPost): string {
  const candidate = prepared.get(attempt);
  if (candidate) {
    prepared.delete(attempt);
    // 同一对象内也可能改写深层字段。只在发送最后一步比较，避免为了校验常驻一棵副本。
    if (!attempt.retryReason && attempt.path === candidate.path && attempt.body === candidate.body
      && isDeepStrictEqual(attempt.headers, candidate.headers)
      && isDeepStrictEqual(JSON.parse(candidate.text), attempt.body)) return candidate.text;
  }
  if (attempt.requestBody === 'original' || attempt.requestBody === 'model') {
    attempt.requestBody = attempt.retryReason ? 'retry' : 'modified';
  }
  return JSON.stringify(attempt.body);
}
