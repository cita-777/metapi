import { parseEnv } from 'node:util';

export const protocols = [
  { name: 'CHAT', platform: 'new-api', path: '/v1/chat/completions', streams: [false, true] },
  { name: 'RESPONSES', platform: 'openai', path: '/v1/responses', streams: [false] },
  { name: 'ANTHROPIC', platform: 'claude', path: '/v1/messages', streams: [true] },
  { name: 'GEMINI', platform: 'gemini', streams: [false] },
];

export const HUMAN = 'needs a human';

export function aggregate(rows) {
  if (!rows.length || rows.some(row => row.verdict === 'stop')) return 'stop';
  return rows.some(row => row.verdict === HUMAN) ? HUMAN : 'pass';
}

// 文件仅允许单行赋值，不执行 shell 展开，也不把内容写入 process.env。
export function parseLiveEnv(text) {
  const result = Object.create(null);
  for (const line of text.split(/\r?\n/)) {
    if (/^\s*(?:#|$)/.test(line)) continue;
    const match = /^\s*(?:export\s+)?(METAPI_LIVE_[A-Z0-9_]+)\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'#]*)\s*(?:#.*)?$/.exec(line);
    if (!match || Object.hasOwn(result, match[1])) throw new Error('invalid live env file');
    result[match[1]] = parseEnv(line.trim())[match[1]];
  }
  return result;
}

export function configuration(name, env, file = {}) {
  const prefix = `METAPI_LIVE_${name}_`;
  const fields = ['BASE_URL', 'API_KEY', 'MODEL'];
  const value = key => (env[key] ?? file[key] ?? '').trim();
  const missing = fields.map(field => prefix + field).filter(key => !value(key));
  if (missing.length) return { missing };
  const [base, apiKey, model] = fields.map(field => value(prefix + field));
  const url = URL.parse(base);
  if (url?.hostname === 'localhost') url.hostname = '127.0.0.1';
  const loopback = url && ['127.0.0.1', '[::1]'].includes(url.hostname);
  if (!url || url.username || url.password || url.search || url.hash
    || !(url.protocol === 'https:' || (url.protocol === 'http:' && loopback))) {
    return { invalid: prefix + 'BASE_URL' };
  }
  if (/\s/.test(apiKey)) return { invalid: prefix + 'API_KEY' };
  if (name === 'GEMINI' && !/^[\w.-]+$/.test(model)) return { invalid: prefix + 'MODEL' };
  return { url: url.href, apiKey, model, loopback };
}

export function inferenceRequest({ name, path }, model, stream) {
  const input = 'Reply only OK';
  const messages = [{ role: 'user', content: input }];
  const limit = 16;
  if (name === 'GEMINI') {
    return {
      path: `/v1beta/models/${model}:generateContent`,
      body: { contents: [{ role: 'user', parts: [{ text: input }] }], generationConfig: { maxOutputTokens: limit } },
    };
  }
  if (name === 'RESPONSES') return { path, body: { model, input, max_output_tokens: limit, stream } };
  const body = { model, messages, max_tokens: limit, stream };
  if (name === 'CHAT' && stream) body.stream_options = { include_usage: true };
  return { path, body };
}

// 上游可能在任意字段回显 URL、请求头、编码或截断的 key。正文只保留白名单中的
// 标准错误码，其余文本全部遮蔽。先处理完整正文，再限制摘要长度。
const errorCodes = [
  'insufficient_quota', 'rate_limit_error', 'rate_limit_exceeded', 'resource_exhausted',
  'invalid_api_key', 'authentication_error', 'permission_denied', 'model_not_found',
  'invalid_request_error', 'overloaded_error', 'server_error', 'api_error',
];

export function upstreamError(status, raw) {
  const normalized = raw.toLowerCase();
  const codes = errorCodes.filter(code => normalized.includes(code));
  const errorSummary = (codes.join(', ') || '[redacted]').slice(0, 80);
  const quota = status === 402 || status === 429
    || /insufficient[_ ]quota|quota[_ ]exceeded|exceeded your current quota|rate[_ -]?limit|resource_exhausted|too many requests|insufficient[_ ]balance|credit balance is too low|额度不足|余额不足|限流/i.test(normalized);
  const reason = quota ? '上游限流或额度不足'
    : status === 401 || status === 403 ? '请求未获授权'
    : /model_not_found|model not found/.test(normalized) ? '找不到指定模型'
    : '请求失败';
  return { verdict: quota ? HUMAN : 'stop', reason, errorSummary };
}

// 一次性实例里每个协议只有一个渠道。上一条请求被上游限流后渠道进入冷却，下一条请求选不到渠道，
// 代理直接返回这条固定文案，不会产生代理日志。三个条件同时满足才算限流的后续影响。
export function isCooldownAfterLimit(previous, status, text, logCount) {
  if (status !== 503 || logCount !== 0 || (previous?.upstreamStatus ?? previous?.status) !== 429) return false;
  try {
    return JSON.parse(text).error?.message === 'No available channels for this model';
  } catch {
    return false;
  }
}

// Responses 用尽输出时状态是 incomplete，带不带部分正文都不是代理故障，但也不能算完整通过。
// 其他协议没有这个状态，只在没有正文时归入这里。
const EXHAUSTED = { verdict: HUMAN, reason: '输出 token 用尽，请换用不推理的模型' };

const nonempty = value => typeof value === 'string' && value.trim().length > 0;

export function checkResponse(name, stream, status, type, text) {
  if (status !== 200) return upstreamError(status, text);
  let content = false;
  if (stream) {
    if (!type?.includes('text/event-stream')) return { verdict: 'stop', reason: '未收到 SSE' };
    let ended = false;
    let exhausted = false;
    for (const block of text.split(/\r?\n\r?\n/)) {
      const data = block.split(/\r?\n/).filter(line => line.startsWith('data:')).map(line => line.slice(5).trim()).join('\n');
      if (!data) continue;
      if (data === '[DONE]') {
        if (name === 'CHAT') ended = true;
        continue;
      }
      const frame = JSON.parse(data);
      if (frame.error || frame.type === 'error') return upstreamError(status, data);
      if (name === 'CHAT') {
        content ||= nonempty(frame.choices?.[0]?.delta?.content);
        exhausted ||= frame.choices?.[0]?.finish_reason === 'length';
      } else {
        exhausted ||= frame.delta?.stop_reason === 'max_tokens';
        content ||= nonempty(frame.delta?.text) || nonempty(frame.content_block?.text);
        ended ||= frame.type === 'message_stop';
      }
    }
    if (!ended) return { verdict: 'stop', reason: '缺少流结束事件' };
    if (!content && exhausted) return { ...EXHAUSTED };
  } else {
    const body = JSON.parse(text);
    if (!body.error && body.status === 'incomplete' && body.incomplete_details?.reason === 'max_output_tokens') return { ...EXHAUSTED };
    if (body.error || body.status === 'failed' || body.status === 'incomplete') return upstreamError(status, text);
    if (name === 'CHAT') content = nonempty(body.choices?.[0]?.message?.content);
    if (name === 'RESPONSES') content = nonempty(body.output_text)
      || body.output?.some(item => item.content?.some(part => nonempty(part.text)));
    if (name === 'GEMINI') content = body.candidates?.[0]?.content?.parts?.some(part => nonempty(part.text));
    if (!content && (body.choices?.[0]?.finish_reason === 'length' || body.candidates?.[0]?.finishReason === 'MAX_TOKENS')) {
      return { ...EXHAUSTED };
    }
  }
  if (!content) return { verdict: 'stop', reason: '响应正文为空' };
}

export function checkAccounting(log, model, stream) {
  if (!log || log.status !== 'success' || log.httpStatus !== 200 || log.modelRequested !== model || log.isStream !== stream) {
    return { verdict: 'stop', reason: '缺少匹配的成功代理日志' };
  }
  const { totalTokens, estimatedCost } = log;
  if (!Number.isSafeInteger(totalTokens) || totalTokens <= 0 || log.usageSource === 'unknown') {
    return { verdict: 'stop', reason: '缺少用量' };
  }
  if (!Number.isFinite(estimatedCost) || estimatedCost < 0) {
    return { verdict: 'stop', reason: '缺少计费金额', totalTokens };
  }
  return { verdict: 'pass', totalTokens, estimatedCost };
}
