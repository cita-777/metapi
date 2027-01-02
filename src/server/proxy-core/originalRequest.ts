import { isDeepStrictEqual } from 'node:util';
import type { FastifyRequest } from 'fastify';
import type { ProxyProtocol, RequestBodyMode } from '../../shared/proxyLogMeta.js';
import { config } from '../config.js';
import { matchingConversationEndpoint, usesPlainApiKey, type OriginalContentSource } from './originalContent.js';
import { matchesPayloadRules } from '../services/payloadRules.js';
import { buildOriginalRequestHeaders } from '../services/upstreamRequestBuilder.js';
import { isRecord } from '../shared/values.js';
import { ensureCompactResponsesJsonAcceptHeader } from './capabilities/responsesCompact.js';
import type { ProxyRuntimeRequest } from './executors/types.js';
import { hasUniqueProject, patchOriginalModel } from './originalModel.js';
import { originalRequestEncoding, originalRequestText } from './originalRequestCapture.js';

export type ProxyPost = Pick<ProxyRuntimeRequest, 'path' | 'body' | 'headers' | 'retryReason' | 'requestBody'> & {
  headerOrder?: string[];
};

type PreservationCheck = {
  enabled: boolean;
  credentialsMatch: boolean;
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
  if (!input.credentialsMatch) return { mode: 'credentials' };
  if (input.session) return { mode: 'session' };
  const upstream = matchingConversationEndpoint(input.downstreamPath, input.upstreamPath);
  if (!upstream) return { mode: 'protocol' };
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
  selected: OriginalContentSource & {
    site: { id: number; platform: string };
    tokenValue: string;
  };
  codexAccountId?: string;
  files?: boolean;
  policy?: boolean;
  session?: boolean;
  streamChanged?: boolean;
};

// 按本次请求对象关联，克隆、兼容重试和另一通道不能继承字节。
const prepared = new WeakMap<ProxyPost, {
  text: string;
  path: string;
  body: ProxyPost['body'];
  headers: ProxyPost['headers'];
  encoded?: ReturnType<typeof originalRequestEncoding>;
}>();

function keepOriginal<T extends ProxyPost>(request: FastifyRequest, attempt: T, text: string, keepEncoding: boolean): T {
  // 只记字段名，不保留下游凭据或其他被过滤的值。
  attempt.headerOrder = request.raw.rawHeaders.filter((_, index) => index % 2 === 0);
  prepared.set(attempt, {
    text, path: attempt.path, body: attempt.body, headers: { ...attempt.headers },
    encoded: keepEncoding && attempt.requestBody === 'original' ? originalRequestEncoding(request) : undefined,
  });
  return attempt;
}

export function prepareOriginalAntigravityRequest(
  target: Omit<ProxyRuntimeRequest, 'body' | 'headers'>,
  { request, selected, model, requestedModel, downstreamPath }: OriginalContext,
): ProxyRuntimeRequest | undefined {
  const { site } = selected;
  const { body } = request;
  const projectId = target.runtime?.oauthProjectId;
  // 计数由路由填充 request.model，也可能要拆开 generateContentRequest。
  if (target.runtime?.action === 'countTokens') return;
  if (target.retryReason || !site.preserveOriginalContent || site.platform !== 'antigravity' || !projectId
    || !isRecord(body) || body.project !== projectId || !isRecord(body.request)
    || body.request.model !== undefined
    || body.model !== model || requestedModel !== model || downstreamPath !== target.path.split('?', 1)[0]
    || matchesPayloadRules({ rules: config.payloadRules, protocol: site.platform, siteId: site.id, modelName: model, requestedModel })) return;
  const source = originalRequestText(request);
  if (!source || !hasUniqueProject(source) || !patchOriginalModel(source, body, model, 'top')) return;
  const headers = buildOriginalRequestHeaders(request.headers, 'antigravity', selected.tokenValue);
  return keepOriginal(request, { ...target, body, headers, requestBody: 'original' }, source, true);
}

export function prepareOriginalRequest<T extends ProxyPost>(normal: T, input: OriginalContext): T {
  const { selected, request, downstreamPath, model, requestedModel } = input;
  const { site } = selected;
  if (!site.preserveOriginalContent || normal.retryReason === 'oauth_refresh') return normal;
  const decision = decideOriginalRequest({
    enabled: site.preserveOriginalContent,
    credentialsMatch: !!input.codexAccountId || usesPlainApiKey(selected),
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
  let headers = buildOriginalRequestHeaders(request.headers, protocol, selected.tokenValue, input.codexAccountId);
  if (protocol === 'messages') {
    const beta = (request.query as Record<string, unknown>).beta;
    path = path.split('?', 1)[0] + (beta === 'true' || beta === 'false' ? '?beta=' + beta : '');
  } else if (protocol === 'responses' && downstreamPath.endsWith('/compact')) {
    headers = ensureCompactResponsesJsonAcceptHeader(headers, { sitePlatform: site.platform });
  }
  return keepOriginal(request, {
    ...normal, path, headers, body: decision.body, requestBody: decision.mode,
  }, decision.text, !!input.codexAccountId);
}

export function serializeProxyRequest(attempt: ProxyPost) {
  const candidate = prepared.get(attempt);
  if (candidate) {
    prepared.delete(attempt);
    // 同一对象内也可能改写深层字段。只在发送最后一步比较，避免为了校验常驻一棵副本。
    if (!attempt.retryReason && attempt.path === candidate.path && attempt.body === candidate.body
      && isDeepStrictEqual(attempt.headers, candidate.headers)
      && isDeepStrictEqual(JSON.parse(candidate.text), attempt.body)) {
      if (candidate.encoded) {
        const { chunks, encoding } = candidate.encoded;
        const body = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks);
        return { body, headers: { ...attempt.headers, 'content-encoding': encoding } };
      }
      return { body: candidate.text, headers: attempt.headers };
    }
  }
  if (attempt.requestBody === 'original' || attempt.requestBody === 'model') {
    attempt.requestBody = attempt.retryReason ? 'retry' : 'modified';
  }
  return { body: JSON.stringify(attempt.body), headers: attempt.headers };
}
