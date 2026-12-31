// 录制与回放共用的纯函数：脱敏、泄漏扫描、JSONL 编解码、SSE 分帧和请求匹配。零依赖。
import { readFileSync } from 'node:fs';

export const CASSETTE_VERSION = 1;
export const REQUEST_HEADERS = ['accept', 'anthropic-beta', 'anthropic-version', 'content-type', 'openai-beta'];
export const RESPONSE_HEADERS = ['content-type', 'retry-after'];

const PLACEHOLDER = /^\[REDACTED(?::[a-z0-9<=-]+)?\]$/;
const ID_PLACEHOLDER = /^(?:[A-Za-z]{1,12}[-_])?cassette\d+$/;
const SECRET_FIELD = /^(?:x-)?(?:api[-_]?key|key|access[-_]?token|refresh[-_]?token|id[-_]?token|secret|client[-_]?secret|password|passwd|authorization|cookie|credentials?|goog-api-key)$/i;
const SECRET_PARAM = /^(?:key|api[-_]?key|access[-_]?token|token|auth|authorization|sig|signature)$/i;
export const isSecretParam = (name) => SECRET_PARAM.test(name);
const ACCOUNT_FIELD = /^(?:user|email|user_email|organization|org|project|account|safety_identifier|prompt_cache_key)$/i;
const OPAQUE_FIELD = /^(?:signature|encrypted_content|thought_signature|thoughtSignature)$/;
// 请求体只保留这些枚举类字符串；提示词、名称和其他自由文本一律替换为长度级别占位符。
const KEEP_REQUEST_STRING = new Set([
  'model', 'role', 'type', 'object', 'status', 'tool_choice', 'reasoning_effort', 'effort', 'service_tier',
  'truncation', 'detail', 'format', 'modalities', 'media_type', 'mime_type', 'mimeType', 'responseMimeType',
  'response_mime_type', 'encoding_format', 'verbosity', 'finish_reason', 'stop_reason',
]);
const EMAIL = /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/g;
const ACCOUNT_ID = /\b(org|proj|acct|user)([-_])([A-Za-z0-9]{12,})\b/g;
// 路径里的资源 ID（如 resp_abc123）：字母前缀加含数字的尾部，避免误伤 count_tokens 这类端点名。
const PATH_ID = /^[A-Za-z]{2,12}[-_](?=[A-Za-z]*\d)[A-Za-z0-9]{8,}$/;
const FRAGMENT = 8;

const isObject = (value) => Boolean(value) && typeof value === 'object' && !Array.isArray(value);
const isIdField = (name) => name === 'id' || name === 'system_fingerprint' || /_id$/i.test(name) || /[a-z]Id$/.test(name);
const sortedEntries = (value) => Object.entries(value ?? {}).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));

/** 保留结构与长度级别：只记录不小于原长度的 2 的幂（最少 8）。 */
export function textPlaceholder(length) {
  return length === 0 ? '' : `[REDACTED:len<=${2 ** Math.max(3, Math.ceil(Math.log2(length)))}]`;
}

function scrubText(value) {
  return value.replace(EMAIL, '[REDACTED:email]').replace(ACCOUNT_ID, (match, kind, separator, tail) => (
    /\d/.test(tail) && /[A-Za-z]/.test(tail) ? `${kind}${separator}[REDACTED]` : match
  ));
}

/** 唯一 ID 按首次出现顺序换成稳定占位符，保留 `chatcmpl-`、`resp_` 这类前缀，前后引用仍然对得上。 */
function createIdMap() {
  const ids = new Map();
  return (value) => {
    if (value === '' || ID_PLACEHOLDER.test(value) || PLACEHOLDER.test(value)) return value;
    let mapped = ids.get(value);
    if (!mapped) {
      const prefix = /^[A-Za-z]{1,12}[-_]/.exec(value)?.[0] ?? '';
      mapped = `${prefix}cassette${ids.size + 1}`;
      ids.set(value, mapped);
    }
    return mapped;
  };
}

function mapEntries(value, map) {
  return Object.fromEntries(Object.entries(value).map(([name, child]) => [name, map(name, child)]));
}

function redactRequestValue(value, field, mapId) {
  if (typeof value === 'string') {
    if (PLACEHOLDER.test(value)) return value;
    if (field && SECRET_FIELD.test(field)) return '[REDACTED:secret]';
    if (field && isIdField(field)) return mapId(value);
    if (field && KEEP_REQUEST_STRING.has(field)) return scrubText(value);
    return textPlaceholder(value.length);
  }
  if (Array.isArray(value)) return value.map((item) => redactRequestValue(item, field, mapId));
  if (isObject(value)) return mapEntries(value, (name, child) => redactRequestValue(child, name, mapId));
  return value;
}

function redactResponseValue(value, field, mapId, parent) {
  if (typeof value === 'string') {
    if (PLACEHOLDER.test(value)) return value;
    if (field && SECRET_FIELD.test(field)) return '[REDACTED:secret]';
    if ((field && OPAQUE_FIELD.test(field)) || (field === 'data' && parent?.type === 'redacted_thinking')) {
      return '[REDACTED:opaque]';
    }
    if (field && ACCOUNT_FIELD.test(field)) return '[REDACTED:account]';
    if (field && isIdField(field)) return mapId(value);
    // Responses API 会在响应里回显 instructions，按提示词处理。
    if (field === 'instructions') return textPlaceholder(value.length);
    return scrubText(value);
  }
  if (Array.isArray(value)) return value.map((item) => redactResponseValue(item, field, mapId, parent));
  if (isObject(value)) {
    return mapEntries(value, (name, child) => (name === 'metadata' && isObject(child)
      ? redactRequestValue(child, undefined, mapId)
      : redactResponseValue(child, name, mapId, value)));
  }
  return value;
}

function pickHeaders(headers, allowed) {
  const lower = new Map(Object.entries(headers ?? {}).map(([name, value]) => [name.toLowerCase(), value]));
  return Object.fromEntries(allowed.filter((name) => lower.get(name) != null)
    .map((name) => [name, scrubText(Array.isArray(lower.get(name)) ? lower.get(name).join(', ') : String(lower.get(name)))]));
}

function redactQuery(query) {
  return Object.fromEntries(sortedEntries(query).map(([name, value]) => [name, isSecretParam(name)
    ? '[REDACTED]'
    : Array.isArray(value) ? value.map((item) => scrubText(String(item))) : scrubText(String(value))]));
}

function redactPath(path, mapId) {
  return String(path).split('/').map((segment) => (PATH_ID.test(segment) ? mapId(segment) : scrubText(segment))).join('/');
}

function redactFrame(frame, mapId) {
  const out = { t: frame.t };
  if (frame.comment !== undefined) out.comment = scrubText(frame.comment);
  if (frame.event !== undefined) out.event = scrubText(frame.event);
  if (frame.id !== undefined) out.id = mapId(frame.id);
  if (frame.retry !== undefined) out.retry = frame.retry;
  if (frame.data !== undefined) {
    out.data = typeof frame.data === 'string' ? scrubText(frame.data) : redactResponseValue(frame.data, undefined, mapId);
  }
  if (frame.unterminated) out.unterminated = true;
  return out;
}

/**
 * 写入前脱敏。请求头和响应头只留白名单；查询参数里的密钥置空；请求体除枚举类字段外全部替换；
 * 响应里的唯一 ID、账号字段、邮箱和不透明签名被替换，正文保留以便回放断言。
 * 已知密钥不在这里盲目替换：它出现在意料之外的位置时由 findLeaks 拦下，不写录制。
 */
export function redactExchanges(exchanges) {
  const mapId = createIdMap();
  return exchanges.map((exchange, seq) => {
    const { request, response } = exchange;
    const redacted = {
      v: CASSETTE_VERSION,
      seq,
      request: {
        method: String(request.method).toUpperCase(),
        path: redactPath(request.path, mapId),
        query: redactQuery(request.query),
        headers: pickHeaders(request.headers, REQUEST_HEADERS),
        body: redactRequestValue(request.body ?? null, undefined, mapId),
      },
      response: { status: response.status, headers: pickHeaders(response.headers, RESPONSE_HEADERS) },
    };
    if (Array.isArray(response.stream)) redacted.response.stream = response.stream.map((frame) => redactFrame(frame, mapId));
    else redacted.response.body = redactResponseValue(response.body ?? null, undefined, mapId);
    return redacted;
  });
}

export const LEAK_PATTERNS = [
  ['pattern:openai-key', /(?<![A-Za-z0-9])sk-[A-Za-z0-9_*-]{8,}/],
  ['pattern:google-key', /AIza[0-9A-Za-z_-]{20,}/],
  ['pattern:bearer', /\bbearer\s+[A-Za-z0-9._~+/=-]{8,}/i],
  ['pattern:email', /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/],
  ['pattern:private-key', /-----BEGIN [A-Z ]*PRIVATE KEY-----/],
  ['pattern:github-token', /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})/],
  ['pattern:slack-token', /\bxox[abposr]-[A-Za-z0-9-]{10,}/],
  ['pattern:aws-key', /\bAKIA[0-9A-Z]{16}\b/],
  ['pattern:jwt', /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\./],
];

/** 32 位以上、同时含大小写字母和数字，或含字母的长十六进制串，视为疑似密钥或令牌。 */
function hasLongRandom(text) {
  for (const [token] of text.matchAll(/[A-Za-z0-9+/=_-]{32,}/g)) {
    const digit = /\d/.test(token);
    if (digit && /[a-z]/.test(token) && /[A-Z]/.test(token)) return true;
    if (digit && /^[0-9a-f]{32,}$/i.test(token) && /[a-f]/i.test(token)) return true;
  }
  return false;
}

function base64Forms(secret) {
  // 密钥在 Basic 认证等场景会以 base64 出现；三种字节对齐各取一段稳定的中间部分。
  return [0, 1, 2].map((shift) => {
    const encoded = Buffer.from('x'.repeat(shift) + secret).toString('base64');
    const start = Math.ceil(shift * 4 / 3) + 1;
    return encoded.slice(start, encoded.length - 4);
  }).filter((form) => form.length >= FRAGMENT);
}

function secretScanner(secrets) {
  const exact = [...new Set(secrets.filter((secret) => typeof secret === 'string' && secret.length >= FRAGMENT))];
  const fragments = new Set();
  for (const secret of exact) {
    for (let index = 0; index + FRAGMENT <= secret.length; index += 1) fragments.add(secret.slice(index, index + FRAGMENT));
  }
  const encoded = exact.flatMap(base64Forms);
  return (text) => {
    if (exact.some((secret) => text.includes(secret))) return ['secret:exact'];
    const hits = [];
    for (let index = 0; index + FRAGMENT <= text.length; index += 1) {
      if (fragments.has(text.slice(index, index + FRAGMENT))) {
        hits.push('secret:fragment');
        break;
      }
    }
    if (encoded.some((form) => text.includes(form))) hits.push('secret:base64');
    return hits;
  };
}

function textRules(scanSecret, text) {
  const rules = scanSecret(text);
  for (const [rule, pattern] of LEAK_PATTERNS) if (pattern.test(text)) rules.push(rule);
  if (hasLongRandom(text)) rules.push('pattern:long-random');
  return rules;
}

// 只有像字段名的键才写进路径；数字较多或过长的键可能本身就是数据，统一写成 [<key>]。
const isPlainKey = (name) => /^[A-Za-z_$][\w$.-]{0,31}$/.test(name) && (name.match(/\d/g)?.length ?? 0) <= 4;

/**
 * 扫描值和对象键。结果只含规则名和 JSON 路径；命中规则或形状可疑的键在路径里写作 `[<key>]`，
 * 因此报告里不会出现任何原文。
 */
export function findLeaks(value, { secrets = [] } = {}) {
  const scanSecret = secretScanner(secrets);
  const findings = new Map();
  const add = (rule, path) => findings.set(`${rule} ${path}`, { rule, path });
  const visit = (node, path) => {
    if (typeof node === 'string') {
      for (const rule of textRules(scanSecret, node)) add(rule, path);
    } else if (Array.isArray(node)) {
      node.forEach((item, index) => visit(item, `${path}[${index}]`));
    } else if (isObject(node)) {
      for (const [name, child] of Object.entries(node)) {
        const rules = textRules(scanSecret, name);
        const segment = rules.length || !isPlainKey(name) ? '[<key>]'
          : /^[A-Za-z_$][\w$]*$/.test(name) ? `.${name}` : `[${JSON.stringify(name)}]`;
        for (const rule of rules) add(rule, path + segment);
        visit(child, path + segment);
      }
    }
  };
  visit(value, '$');
  return [...findings.values()];
}

/** 写入前的最终断言：先按 JSON 结构扫描，再对即将写入的全文用同一组规则兜底，结构扫描漏掉的记在 `$`。 */
export function checkCassette(cassette, { secrets = [], text = serializeCassette(cassette) } = {}) {
  const findings = findLeaks(cassette, { secrets });
  const covered = new Set(findings.map(({ rule }) => rule));
  for (const rule of textRules(secretScanner(secrets), text)) {
    if (!covered.has(rule)) findings.push({ rule, path: '$' });
  }
  return findings;
}

export function serializeCassette(exchanges) {
  return exchanges.map((exchange) => JSON.stringify(exchange)).join('\n') + '\n';
}

/**
 * @typedef {{ t: number, event?: string, id?: string, comment?: string, retry?: string, data?: unknown, unterminated?: boolean }} ReplayFrame
 * @typedef {object} ReplayExchange
 * @property {number} [v]
 * @property {number} [seq]
 * @property {{ method: string, path: string, query?: Record<string, string | string[]>, headers?: Record<string, string>, body?: unknown }} request
 * @property {{ status: number, headers?: Record<string, string> } & ({ stream: ReplayFrame[], body?: never } | { body: unknown, stream?: never })} response
 */

/**
 * @param {string} text
 * @returns {ReplayExchange[]}
 */
export function parseCassette(text) {
  const lines = text.split('\n');
  if (lines.at(-1) === '') lines.pop();
  return lines.map((line, index) => {
    let exchange;
    try {
      exchange = JSON.parse(line);
    } catch {
      throw new Error(`cassette line ${index + 1} is not valid JSON`);
    }
    const { request, response } = exchange ?? {};
    if (exchange?.v !== CASSETTE_VERSION || exchange.seq !== index) {
      throw new Error(`cassette line ${index + 1} must have v=${CASSETTE_VERSION} and seq=${index}`);
    }
    if (typeof request?.method !== 'string' || typeof request.path !== 'string' || !isObject(request.query)
      || !isObject(request.headers)) {
      throw new Error(`cassette line ${index + 1} has an invalid request`);
    }
    if (!Number.isInteger(response?.status) || !isObject(response.headers)
      || Array.isArray(response.stream) === ('body' in response)) {
      throw new Error(`cassette line ${index + 1} needs a status, headers and exactly one of body or stream`);
    }
    return exchange;
  });
}

export function loadCassette(file) {
  return parseCassette(readFileSync(file, 'utf8'));
}

export function queryObject(searchParams) {
  const query = {};
  for (const name of new Set(searchParams.keys())) {
    const values = searchParams.getAll(name);
    query[name] = values.length === 1 ? values[0] : values;
  }
  return query;
}

/** 上游可能用到的凭据位置；录制器把这些值也加入扫描清单。 */
export function credentialValues(headers, searchParams) {
  const values = [];
  const authorization = headers.authorization;
  if (typeof authorization === 'string') values.push(authorization.replace(/^\s*(?:bearer|basic)\s+/i, '').trim());
  for (const name of ['x-api-key', 'x-goog-api-key', 'api-key']) {
    if (typeof headers[name] === 'string') values.push(headers[name].trim());
  }
  for (const [name, value] of searchParams) if (isSecretParam(name)) values.push(value.trim());
  return values.filter((value) => value.length >= FRAGMENT);
}

function parseSseData(text) {
  try {
    const parsed = JSON.parse(text);
    if (parsed && typeof parsed === 'object') return parsed;
  } catch {
    // [DONE] 等非 JSON 数据原样保留。
  }
  return text;
}

function parseSseBlock(block) {
  const frame = {};
  const data = [];
  for (const line of block.split('\n')) {
    if (line === '') continue;
    if (line.startsWith(':')) {
      frame.comment = frame.comment === undefined ? line.slice(1) : `${frame.comment}\n${line.slice(1)}`;
      continue;
    }
    const colon = line.indexOf(':');
    const field = colon === -1 ? line : line.slice(0, colon);
    let value = colon === -1 ? '' : line.slice(colon + 1);
    if (value.startsWith(' ')) value = value.slice(1);
    if (field === 'data') data.push(value);
    else if (field === 'event' || field === 'id' || field === 'retry') frame[field] = value;
  }
  if (data.length) frame.data = parseSseData(data.join('\n'));
  return Object.keys(frame).length ? frame : undefined;
}

/** 把任意切分的 SSE 字节流还原成事件序列；每个事件带完整到达时相对响应开始的毫秒数。 */
export function createSseCollector() {
  const frames = [];
  let buffer = '';
  let carriage = '';
  const drain = (t) => {
    let index;
    while ((index = buffer.indexOf('\n\n')) !== -1) {
      const frame = parseSseBlock(buffer.slice(0, index));
      buffer = buffer.slice(index + 2);
      if (frame) frames.push({ t, ...frame });
    }
  };
  return {
    push(chunk, t) {
      let text = carriage + chunk;
      carriage = text.endsWith('\r') ? '\r' : '';
      if (carriage) text = text.slice(0, -1);
      buffer += text.replace(/\r\n?/g, '\n');
      drain(t);
    },
    finish(t) {
      buffer += carriage ? '\n' : '';
      carriage = '';
      drain(t);
      const tail = buffer.trim() ? parseSseBlock(buffer) : undefined;
      buffer = '';
      if (tail) frames.push({ t, ...tail, unterminated: true });
      return frames;
    },
  };
}

export function renderSseFrame(frame) {
  let out = '';
  if (frame.comment !== undefined) for (const line of frame.comment.split('\n')) out += `:${line}\n`;
  for (const field of ['event', 'id', 'retry']) if (frame[field] !== undefined) out += `${field}: ${frame[field]}\n`;
  if (frame.data !== undefined) {
    const text = typeof frame.data === 'string' ? frame.data : JSON.stringify(frame.data);
    for (const line of text.split('\n')) out += `data: ${line}\n`;
  }
  return frame.unterminated ? out : `${out}\n`;
}

function rolesOf(body) {
  const roles = [];
  if (['system', 'instructions', 'systemInstruction', 'system_instruction'].some((name) => body[name] != null)) {
    roles.push('system');
  }
  const contents = Array.isArray(body.contents);
  const items = Array.isArray(body.messages) ? body.messages : contents ? body.contents
    : typeof body.input === 'string' ? [{ role: 'user' }] : Array.isArray(body.input) ? body.input : [];
  for (const item of items) {
    roles.push(typeof item?.role === 'string' ? item.role : typeof item?.type === 'string' ? item.type : contents ? 'user' : 'unknown');
  }
  return roles;
}

function toolCount(body) {
  if (!Array.isArray(body.tools)) return 0;
  return body.tools.reduce((sum, tool) => {
    const declarations = tool?.functionDeclarations ?? tool?.function_declarations;
    return sum + (Array.isArray(declarations) ? declarations.length : 1);
  }, 0);
}

/**
 * 回放匹配键：方法、路径、非密钥查询参数、模型、是否流式、对话角色序列和工具数量。
 * 这些决定上游返回什么；提示词正文（已脱敏）、采样参数和请求头不参与匹配，
 * 以免 metapi 补默认值或调整请求头就让回放失效。
 * @param {ReplayExchange['request']} request
 * @returns {{ method: string, path: string, query: Record<string, string | string[]>, model: string | null, stream: boolean, roles: string[], tools: number }}
 */
export function requestKey(request) {
  const body = isObject(request.body) ? request.body : {};
  const native = /\/models\/([^/:]+):(generateContent|streamGenerateContent)$/.exec(request.path);
  return {
    method: String(request.method).toUpperCase(),
    path: request.path,
    query: Object.fromEntries(sortedEntries(request.query).filter(([name]) => !isSecretParam(name))),
    model: native ? decodeURIComponent(native[1]) : typeof body.model === 'string' ? body.model : null,
    stream: native ? native[2] === 'streamGenerateContent' : body.stream === true,
    roles: rolesOf(body),
    tools: toolCount(body),
  };
}

const sameKey = (left, right) => JSON.stringify(left) === JSON.stringify(right);

/**
 * 按录制顺序逐条匹配。不匹配的请求不消耗录制；结束时未匹配和未消费都算失败。
 * @param {ReplayExchange[]} exchanges
 */
export function createReplay(exchanges) {
  const expected = exchanges.map((exchange) => ({ exchange, key: requestKey(exchange.request) }));
  /** @type {{ reason?: string, request: ReturnType<typeof requestKey>, expected: { seq?: number, request: ReturnType<typeof requestKey> } | null }[]} */
  const unmatched = [];
  let cursor = 0;
  return {
    take(request, reason) {
      const key = requestKey(request);
      const next = expected[cursor];
      if (!reason && next && sameKey(key, next.key)) {
        cursor += 1;
        return next.exchange;
      }
      unmatched.push({
        ...(reason ? { reason } : {}),
        request: key,
        expected: next ? { seq: next.exchange.seq, request: next.key } : null,
      });
      return undefined;
    },
    report() {
      return {
        unmatched: unmatched.slice(),
        unconsumed: expected.slice(cursor).map(({ exchange, key }) => ({ seq: exchange.seq, request: key })),
      };
    },
  };
}

export function assertReplayComplete(report) {
  if (report.unmatched.length || report.unconsumed.length) {
    throw new Error(`cassette replay incomplete: ${report.unmatched.length} unmatched request(s), `
      + `${report.unconsumed.length} unconsumed exchange(s)\n${JSON.stringify(report, null, 2)}`);
  }
}
