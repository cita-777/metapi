// 只存固定的端点类别。模型名、地址、查询参数和原始错误不进入派发记录。
const endpoints = new Map([
  ['/v1/chat/completions', 'chat'], ['/chat/completions', 'chat'], ['/v1beta/openai/chat/completions', 'chat'],
  ['/v1/messages', 'messages'], ['/v1/messages/count_tokens', 'messages'],
  ['/v1/responses', 'responses'], ['/responses', 'responses'], ['/v1beta/openai/responses', 'responses'],
  ['/v1/responses/compact', 'responses'], ['/responses/compact', 'responses'], ['/v1beta/openai/responses/compact', 'responses'],
  [':generateContent', 'gemini'], [':streamGenerateContent', 'gemini'], [':countTokens', 'gemini'],
  ['/v1/embeddings', 'embeddings'], ['/v1/completions', 'completions'], ['/v1/rerank', 'rerank'],
  ['/v1/images/generations', 'images'], ['/v1/images/edits', 'images'], ['/v1/search', 'search'], ['/v1/videos', 'videos'],
]);
const protocols = new Set(endpoints.values());
const transports = new Set(['http', 'sse', 'websocket']);
const retryReasons = new Set(['body', 'headers', 'media_type', 'oauth_refresh', 'previous_response',
  'compact', 'transport', 'endpoint', 'address', 'capacity']);
const bodyModes = new Set(['original', 'model', 'credentials', 'protocol', 'stream', 'session',
  'policy', 'files', 'source', 'modified', 'retry']);
const streamEndReasons = new Set(['completed', 'upstream_error', 'client_abort', 'timeout']);

// 展示与数据库搜索共用同一条规则。只识别开头的一段完整记录，正文里的方括号不参与匹配。
function alternatives(values) {
  return `(?:${Array.from(values, (value) => value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})`;
}
const transportPattern = alternatives(transports);
const dispatchPattern = `${alternatives(endpoints.keys())},${transportPattern},${alternatives(retryReasons)}?(?:,${alternatives(bodyModes)})?`;
export const proxyProtocolPrefix = new RegExp(
  String.raw`^\s*\[wire:(1\|${alternatives(protocols)}\|${transportPattern}\|${alternatives(streamEndReasons)}?(?:\|${dispatchPattern})*)\]\s*`,
);

export function classifyProxyEndpoint(path) {
  const pathname = path.split('?', 1)[0];
  const endpoint = pathname.match(/:(?:streamGenerateContent|generateContent|countTokens)$/)?.[0] ?? pathname;
  const protocol = endpoints.get(endpoint);
  return protocol ? { endpoint, protocol } : null;
}

// 一个前缀对应一条原有的尝试日志。地址池切换和兼容重试都保留各自的实际端点。
export function serializeProxyProtocol({ downstreamProtocol, downstreamTransport, streamEndReason, dispatches }) {
  const fields = ['1', downstreamProtocol, downstreamTransport, streamEndReason ?? ''];
  if (!protocols.has(downstreamProtocol) || !transports.has(downstreamTransport)
    || (streamEndReason != null && !streamEndReasons.has(streamEndReason))) return '';
  for (const { endpoint, transport, retryReason, requestBody } of dispatches) {
    if (!endpoints.has(endpoint) || !transports.has(transport) || (retryReason && !retryReasons.has(retryReason))) return '';
    if (requestBody && !bodyModes.has(requestBody)) return '';
    fields.push([endpoint, transport, retryReason ?? '', ...(requestBody ? [requestBody] : [])].join(','));
  }
  return `[wire:${fields.join('|')}]`;
}

function parseProxyProtocol(raw) {
  const [, downstreamProtocol, downstreamTransport, end, ...entries] = raw.split('|');
  const dispatches = [];
  const reasons = new Set();
  for (const entry of entries) {
    const [endpoint, transport, retryReason, requestBody] = entry.split(',');
    dispatches.push({ endpoint, transport, ...(retryReason ? { retryReason } : {}), ...(requestBody ? { requestBody } : {}) });
    if (retryReason) reasons.add(retryReason);
  }
  const last = dispatches.at(-1);
  const upstreamProtocol = endpoints.get(last?.endpoint) ?? null;
  return {
    downstreamProtocol, downstreamTransport, upstreamProtocol, upstreamEndpoint: last?.endpoint ?? null,
    upstreamTransport: last?.transport ?? null, converted: last ? downstreamProtocol !== upstreamProtocol : null,
    dispatchCount: dispatches.length, retryReasons: [...reasons], streamEndReason: end || null, dispatches,
  };
}

export function parseProxyLogMetadata(rawMessage) {
  const prefix = rawMessage.match(proxyProtocolPrefix);
  if (!prefix) return parseProxyLogFields(rawMessage);
  return {
    protocol: parseProxyProtocol(prefix[1]),
    ...parseProxyLogFields(rawMessage.slice(prefix[0].length)),
  };
}

// 上游原文只能复用旧标签。只有读取已存储的日志时才解析首段协议记录。
export function parseProxyLogFields(rawMessage) {
  const clientMatch = rawMessage.match(/\[client:([^\]]+)\]/i);
  const sessionMatch = rawMessage.match(/\[session:([^\]]+)\]/i);
  const downstreamMatch = rawMessage.match(/\[downstream:([^\]]+)\]/i);
  const upstreamMatch = rawMessage.match(/\[upstream:([^\]]+)\]/i);
  const usageMatch = rawMessage.match(/\[usage:([^\]]+)\]/i);
  const messageText = rawMessage.replace(
    /^\s*(?:\[(?:client|session|downstream|upstream|usage):[^\]]+\]\s*)+/i,
    '',
  ).trim();

  return {
    clientKind: clientMatch?.[1]?.trim() || null,
    sessionId: sessionMatch?.[1]?.trim() || null,
    downstreamPath: downstreamMatch?.[1]?.trim() || null,
    upstreamPath: upstreamMatch?.[1]?.trim() || null,
    usageSource: usageMatch?.[1]?.trim() || null,
    messageText,
  };
}
