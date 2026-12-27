import type { FastifyReply } from 'fastify';
import type { ConversationProtocol } from '../../shared/proxyLogMeta.js';
import { withoutConnectionHeaders } from '../shared/headers.js';
import { isRecord } from '../shared/values.js';
import { matchingConversationEndpoint, usesPlainApiKey, type OriginalContentSource } from './originalContent.js';
import type { RuntimeResponse } from './executors/types.js';

type ResponseShape = 'json' | 'sse' | 'array';
type ResponseCheck = {
  selected: OriginalContentSource;
  downstreamPath: string;
  upstreamPath: string;
  upstream: Pick<RuntimeResponse, 'ok' | 'headers'>;
  shape: ResponseShape;
  session?: boolean;
};

export type OriginalResponse = {
  mode: 'original';
  protocol: ConversationProtocol;
  shape: ResponseShape;
  headers: Record<string, string>;
};

export type ResponseDecision = OriginalResponse | {
  mode: 'disabled' | 'credentials' | 'session' | 'protocol' | 'status' | 'shape';
};

const openAiHeaders = ['openai-processing-ms', 'x-ratelimit-remaining-requests', 'x-ratelimit-remaining-tokens'];
const responseHeaders = {
  chat: openAiHeaders,
  responses: openAiHeaders,
  messages: ['request-id', 'anthropic-ratelimit-requests-remaining', 'anthropic-ratelimit-tokens-remaining',
    'anthropic-ratelimit-input-tokens-remaining', 'anthropic-ratelimit-output-tokens-remaining'],
  gemini: [],
};

// 只检查最终一次成功派发，和原始请求是否可用、是否改写或重发无关。
export function decideOriginalResponse(input: ResponseCheck): ResponseDecision {
  const { selected, downstreamPath, upstreamPath, upstream, shape } = input;
  if (!selected.site.preserveOriginalContent) return { mode: 'disabled' };
  if (!usesPlainApiKey(selected)) return { mode: 'credentials' };
  if (input.session) return { mode: 'session' };
  const endpoint = matchingConversationEndpoint(downstreamPath, upstreamPath);
  if (!endpoint) return { mode: 'protocol' };
  if (!upstream.ok) return { mode: 'status' };
  const geminiStream = endpoint.endpoint === ':streamGenerateContent';
  if ((shape === 'array' && !geminiStream)
    || (endpoint.protocol === 'gemini' && geminiStream !== (shape !== 'json'))
    || (endpoint.endpoint.endsWith('/count_tokens') && shape !== 'json')) return { mode: 'shape' };
  const source = withoutConnectionHeaders(Object.fromEntries(upstream.headers));
  const type = source['content-type']?.split(';', 1)[0].trim().toLowerCase() ?? '';
  if (shape === 'sse' ? type !== 'text/event-stream' : !/^application\/(?:[\w.+-]+\+)?json$/.test(type)) {
    return { mode: 'shape' };
  }

  const headers: Record<string, string> = {};
  for (const name of ['content-type', 'x-request-id', ...responseHeaders[endpoint.protocol]]) {
    if (source[name]) headers[name] = source[name];
  }
  return { mode: 'original', protocol: endpoint.protocol, shape, headers };
}

export function responseDebugDecision(decision: ResponseDecision, memoryWrite: unknown = null) {
  if (decision.mode === 'disabled') return memoryWrite;
  return { ...(isRecord(memoryWrite) ? memoryWrite : {}), responseBodyMode: decision.mode };
}

export function setOriginalResponseHeaders(reply: FastifyReply, status: number, decision: OriginalResponse) {
  reply.code(status);
  for (const [name, value] of Object.entries(decision.headers)) {
    if (!reply.hasHeader(name) && !reply.raw.hasHeader(name)) reply.header(name, value);
  }
}

export function sendOriginalJson(reply: FastifyReply, upstream: RuntimeResponse, decision: OriginalResponse, text: string) {
  setOriginalResponseHeaders(reply, upstream.status, decision);
  return reply.send(Buffer.from(text));
}

// 上游以 2xx 包装错误时，不能将错误正文当作原样成功响应提交。
export function originalJsonFailure(payload: unknown) {
  if (!isRecord(payload)) return { status: 502, reason: 'Invalid upstream JSON' };
  if (payload.error || payload.type === 'error' || payload.type === 'response.failed' || payload.status === 'failed') {
    return { status: 502, reason: 'Upstream returned an error response' };
  }
  return null;
}
