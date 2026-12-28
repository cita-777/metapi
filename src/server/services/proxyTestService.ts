import { getDownstreamApiKeyById } from './downstreamApiKeyService.js';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { fetch, File as UndiciFile, FormData as UndiciFormData } from 'undici';
import { config } from '../config.js';
import { isRecord } from '../shared/values.js';
import { cancelReaderOnAbort } from '../shared/async.js';
import { getRuntimeResponseReader, readRuntimeResponseText } from '../proxy-core/executors/types.js';
import {
  normalizeForcedChannelId,
  TESTER_FORCED_CHANNEL_HEADER,
  TESTER_REQUEST_HEADER,
} from '../proxy-core/channelSelection.js';

type UndiciRequestInit = Parameters<typeof fetch>[1];

type TestChatMessage = { role: string; content: string };
type TestTargetFormat = 'openai' | 'claude' | 'responses' | 'gemini';

export type TestChatRequestBody = {
  model?: string;
  messages?: TestChatMessage[];
  targetFormat?: TestTargetFormat;
  stream?: boolean;
  forcedChannelId?: number;
  temperature?: number;
  top_p?: number;
  max_tokens?: number;
  frequency_penalty?: number;
  presence_penalty?: number;
  seed?: number;
};

type ValidatedTestChatPayload = {
  model: string;
  messages: TestChatMessage[];
  targetFormat: TestTargetFormat;
  stream?: boolean;
  forcedChannelId?: number | null;
  temperature?: number;
  top_p?: number;
  max_tokens?: number;
  frequency_penalty?: number;
  presence_penalty?: number;
  seed?: number;
};

type ProxyTestMethod = 'POST' | 'GET' | 'DELETE';
type ProxyTestRequestKind = 'json' | 'multipart' | 'empty';

type ProxyTestMultipartFile = {
  field: string;
  name: string;
  mimeType: string;
  dataUrl: string;
};

export type ProxyTestEnvelope = {
  method?: ProxyTestMethod;
  path?: string;
  requestKind?: ProxyTestRequestKind;
  stream?: boolean;
  jobMode?: boolean;
  rawMode?: boolean;
  forcedChannelId?: number | null;
  downstreamKeyId?: number;
  jsonBody?: unknown;
  rawJsonText?: string;
  multipartFields?: Record<string, string>;
  multipartFiles?: ProxyTestMultipartFile[];
};

export type ValidatedProxyTestEnvelope = {
  method: ProxyTestMethod;
  path: string;
  requestKind: ProxyTestRequestKind;
  stream: boolean;
  jobMode: boolean;
  rawMode: boolean;
  forcedChannelId?: number | null;
  downstreamKeyId?: number;
  jsonBody?: unknown;
  rawJsonText?: string;
  multipartFields?: Record<string, string>;
  multipartFiles?: ProxyTestMultipartFile[];
};

type TestJobStatus = 'pending' | 'succeeded' | 'failed' | 'cancelled';

export type TestProxyJob = {
  id: string;
  status: TestJobStatus;
  envelope: ValidatedProxyTestEnvelope;
  result?: unknown;
  error?: unknown;
  controller?: AbortController | null;
  createdAt: number;
  updatedAt: number;
  expiresAt: number;
};

export const JOB_TTL_MS = 10 * 60 * 1000;
export const JOB_CLEANUP_INTERVAL_MS = 60 * 1000;
export const jobs = new Map<string, TestProxyJob>();

const ALLOWED_PROXY_PATH_PATTERNS: RegExp[] = [
  /^\/v1\/chat\/completions(?:\?.*)?$/i,
  /^\/v1\/files(?:\/[^/?#]+(?:\/content)?)?(?:\?.*)?$/i,
  /^\/v1\/responses(?:\/compact)?(?:\?.*)?$/i,
  /^\/v1\/messages(?:\?.*)?$/i,
  /^\/v1\/embeddings(?:\?.*)?$/i,
  /^\/v1\/search(?:\?.*)?$/i,
  /^\/v1\/images\/(?:generations|edits)(?:\?.*)?$/i,
  /^\/v1\/videos(?:\?.*)?$/i,
  /^\/v1\/videos\/[^/?#]+(?:\?.*)?$/i,
  /^\/gemini\/[^/]+\/models(?:\?.*)?$/i,
  /^\/gemini\/[^/]+\/models\/.+(?:\?.*)?$/i,
  /^\/v1beta\/models(?:\?.*)?$/i,
  /^\/v1beta\/models\/.+(?:\?.*)?$/i,
];

export class UpstreamProxyError extends Error {
  statusCode: number;
  responsePayload: unknown;

  constructor(statusCode: number, responsePayload: unknown) {
    super(`上游请求失败（HTTP ${statusCode}）`);
    this.name = 'UpstreamProxyError';
    this.statusCode = statusCode;
    this.responsePayload = responsePayload;
  }
}

function normalizeErrorPayload(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return { error: { message: text, type: 'upstream_error' } };
  }
}

function normalizeProxyPath(value: unknown): string {
  if (typeof value !== 'string') return '';
  const trimmed = value.trim();
  if (!trimmed) return '';
  try {
    if (/^https?:\/\//i.test(trimmed)) {
      const url = new URL(trimmed);
      return `${url.pathname}${url.search}`;
    }
  } catch {
    // ignore invalid absolute URL
  }
  return trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
}

function isAllowedProxyPath(path: string): boolean {
  return ALLOWED_PROXY_PATH_PATTERNS.some((pattern) => pattern.test(path));
}

export function validateLegacyPayload(
  body: TestChatRequestBody,
  reply: FastifyReply,
): ValidatedTestChatPayload | null {
  if (!body.model || body.model.trim().length === 0) {
    reply.code(400).send({ error: '请先选择模型' });
    return null;
  }

  if (!Array.isArray(body.messages) || body.messages.length === 0) {
    reply.code(400).send({ error: '消息列表不能为空' });
    return null;
  }

  if (body.targetFormat === 'gemini') {
    reply.code(400).send({
      error: '旧版 /api/test/chat 接口不支持 Gemini 格式，请改用代理测试的 Gemini 路径',
    });
    return null;
  }

  const targetFormat: TestTargetFormat = body.targetFormat === 'claude'
    ? 'claude'
    : body.targetFormat === 'responses'
      ? 'responses'
      : 'openai';

  return {
    model: body.model,
    messages: body.messages,
    targetFormat,
    stream: body.stream,
    forcedChannelId: normalizeForcedChannelId(body.forcedChannelId),
    temperature: body.temperature,
    top_p: body.top_p,
    max_tokens: body.max_tokens,
    frequency_penalty: body.frequency_penalty,
    presence_penalty: body.presence_penalty,
    seed: body.seed,
  };
}

function convertOpenAiPayloadToClaudeBody(
  payload: ValidatedTestChatPayload,
  forceStream: boolean,
): Record<string, unknown> {
  const systemContents: string[] = [];
  const messages: Array<{ role: 'user' | 'assistant'; content: string }> = [];

  for (const message of payload.messages) {
    const role = typeof message.role === 'string' ? message.role : 'user';
    const content = typeof message.content === 'string' ? message.content : '';
    if (!content.trim()) continue;

    if (role === 'system') {
      systemContents.push(content);
      continue;
    }

    messages.push({
      role: role === 'assistant' ? 'assistant' : 'user',
      content,
    });
  }

  const body: Record<string, unknown> = {
    model: payload.model,
    stream: forceStream,
    max_tokens: typeof payload.max_tokens === 'number' && Number.isFinite(payload.max_tokens)
      ? payload.max_tokens
      : 4096,
    messages,
  };

  if (systemContents.length > 0) body.system = systemContents.join('\n\n');
  if (typeof payload.temperature === 'number' && Number.isFinite(payload.temperature)) {
    body.temperature = payload.temperature;
  }
  if (typeof payload.top_p === 'number' && Number.isFinite(payload.top_p)) {
    body.top_p = payload.top_p;
  }

  return body;
}

function convertOpenAiPayloadToResponsesBody(
  payload: ValidatedTestChatPayload,
  forceStream: boolean,
): Record<string, unknown> {
  const systemContents: string[] = [];
  const messages: Array<{ role: 'user' | 'assistant'; content: string }> = [];

  for (const message of payload.messages) {
    const role = typeof message.role === 'string' ? message.role : 'user';
    const content = typeof message.content === 'string' ? message.content : '';
    if (!content.trim()) continue;

    if (role === 'system') {
      systemContents.push(content);
      continue;
    }

    messages.push({
      role: role === 'assistant' ? 'assistant' : 'user',
      content,
    });
  }

  const body: Record<string, unknown> = {
    model: payload.model,
    stream: forceStream,
  };

  if (messages.length === 1 && messages[0].role === 'user' && systemContents.length === 0) {
    body.input = messages[0].content;
  } else {
    body.input = messages;
    if (systemContents.length > 0) {
      body.instructions = systemContents.join('\n\n');
    }
  }

  if (typeof payload.temperature === 'number' && Number.isFinite(payload.temperature)) {
    body.temperature = payload.temperature;
  }
  if (typeof payload.top_p === 'number' && Number.isFinite(payload.top_p)) {
    body.top_p = payload.top_p;
  }
  body.max_output_tokens = typeof payload.max_tokens === 'number' && Number.isFinite(payload.max_tokens)
    ? payload.max_tokens
    : 4096;

  return body;
}

export function convertLegacyPayloadToEnvelope(
  payload: ValidatedTestChatPayload,
  forceStream: boolean,
): ValidatedProxyTestEnvelope {
  if (payload.targetFormat === 'claude') {
    return {
      method: 'POST',
      path: '/v1/messages',
      requestKind: 'json',
      stream: forceStream,
      jobMode: false,
      rawMode: false,
      forcedChannelId: payload.forcedChannelId ?? null,
      jsonBody: convertOpenAiPayloadToClaudeBody(payload, forceStream),
    };
  }

  if (payload.targetFormat === 'responses') {
    return {
      method: 'POST',
      path: '/v1/responses',
      requestKind: 'json',
      stream: forceStream,
      jobMode: false,
      rawMode: false,
      forcedChannelId: payload.forcedChannelId ?? null,
      jsonBody: convertOpenAiPayloadToResponsesBody(payload, forceStream),
    };
  }

  return {
    method: 'POST',
    path: '/v1/chat/completions',
    requestKind: 'json',
    stream: forceStream,
    jobMode: false,
    rawMode: false,
    forcedChannelId: payload.forcedChannelId ?? null,
    jsonBody: {
      model: payload.model,
      messages: payload.messages,
      stream: forceStream,
      ...(typeof payload.temperature === 'number' && Number.isFinite(payload.temperature)
        ? { temperature: payload.temperature }
        : {}),
      ...(typeof payload.top_p === 'number' && Number.isFinite(payload.top_p)
        ? { top_p: payload.top_p }
        : {}),
      ...(typeof payload.max_tokens === 'number' && Number.isFinite(payload.max_tokens)
        ? { max_tokens: payload.max_tokens }
        : {}),
      ...(typeof payload.frequency_penalty === 'number' && Number.isFinite(payload.frequency_penalty)
        ? { frequency_penalty: payload.frequency_penalty }
        : {}),
      ...(typeof payload.presence_penalty === 'number' && Number.isFinite(payload.presence_penalty)
        ? { presence_penalty: payload.presence_penalty }
        : {}),
      ...(typeof payload.seed === 'number' && Number.isFinite(payload.seed)
        ? { seed: payload.seed }
        : {}),
    },
  };
}

export function validateProxyEnvelope(
  body: ProxyTestEnvelope,
  reply: FastifyReply,
): ValidatedProxyTestEnvelope | null {
  return normalizeProxyEnvelope(body, (message) => {
    reply.code(400).send({ error: { message, type: 'validation_error' } });
    return null;
  });
}

export function normalizeProxyEnvelope(
  body: ProxyTestEnvelope,
  reject: (message: string) => null,
): ValidatedProxyTestEnvelope | null {
  if (body.downstreamKeyId !== undefined && (!Number.isSafeInteger(body.downstreamKeyId) || body.downstreamKeyId <= 0)) {
    return reject('下游密钥 ID 必须是正整数');
  }
  if (body.downstreamKeyId !== undefined && body.forcedChannelId != null) {
    return reject('下游密钥和指定通道不能同时选择');
  }
  const method = body.method === 'GET' || body.method === 'DELETE' ? body.method : 'POST';
  const path = normalizeProxyPath(body.path);

  if (!path) {
    return reject('请求路径不能为空');
  }

  if (!isAllowedProxyPath(path)) {
    return reject(`不支持测试此请求路径：${path.split(/[?#]/, 1)[0]}`);
  }

  const requestKind: ProxyTestRequestKind = body.requestKind === 'multipart'
    ? 'multipart'
    : body.requestKind === 'empty'
      ? 'empty'
      : 'json';

  if (method !== 'POST' && requestKind !== 'empty') {
    return reject(`请求方式 ${method} 在测试器中仅支持空请求体`);
  }

  const envelope: ValidatedProxyTestEnvelope = {
    method,
    path,
    requestKind,
    stream: body.stream === true,
    jobMode: body.jobMode === true,
    rawMode: body.rawMode === true,
    downstreamKeyId: body.downstreamKeyId,
    forcedChannelId: normalizeForcedChannelId(body.forcedChannelId),
  };

  if (requestKind === 'json') {
    if (typeof body.rawJsonText === 'string' && body.rawJsonText.trim().length > 0) {
      envelope.rawJsonText = body.rawJsonText;
    }
    if (body.jsonBody !== undefined) {
      envelope.jsonBody = body.jsonBody;
    }
    if (envelope.rawMode && typeof envelope.rawJsonText !== 'string') {
      return reject('开启原始 JSON 模式时必须填写请求正文');
    }
  }

  if (requestKind === 'multipart') {
    envelope.multipartFields = isRecord(body.multipartFields)
      ? Object.fromEntries(
        Object.entries(body.multipartFields)
          .filter((entry): entry is [string, string] => typeof entry[0] === 'string' && typeof entry[1] === 'string'),
      )
      : {};
    envelope.multipartFiles = Array.isArray(body.multipartFiles)
      ? body.multipartFiles
        .filter((item): item is ProxyTestMultipartFile => (
          !!item
          && typeof item.field === 'string'
          && item.field.trim().length > 0
          && typeof item.name === 'string'
          && item.name.trim().length > 0
          && typeof item.mimeType === 'string'
          && item.mimeType.trim().length > 0
          && typeof item.dataUrl === 'string'
          && item.dataUrl.trim().length > 0
        ))
      : [];
    if ((envelope.multipartFiles?.length || 0) === 0 && Object.keys(envelope.multipartFields || {}).length === 0) {
      return reject('multipart 请求必须至少包含表单字段或上传文件');
    }
  }

  return envelope;
}

function decodeDataUrl(dataUrl: string): { mimeType: string; buffer: Buffer } {
  const match = /^data:([^;,]+)?;base64,(.+)$/i.exec(dataUrl.trim());
  if (!match) {
    throw new Error('上传文件的 dataUrl 必须是 Base64 Data URL');
  }
  return {
    mimeType: match[1] || 'application/octet-stream',
    buffer: Buffer.from(match[2], 'base64'),
  };
}

function createDefaultHeadersForPath(path: string, credential: string): Record<string, string> {
  if (/^\/v1\/messages$/i.test(path)) {
    return {
      'x-api-key': credential,
      'anthropic-version': '2023-06-01',
    };
  }

  if (/^\/(?:gemini\/[^/]+\/models\/.+|v1beta\/models\/.+)$/i.test(path)) {
    return {
      'x-goog-api-key': credential,
    };
  }

  return {
    Authorization: `Bearer ${credential}`,
  };
}

function applyStreamOverride(value: unknown, forceStream: boolean): unknown {
  if (!isRecord(value)) return value;
  return {
    ...value,
    stream: forceStream,
  };
}

function serializeJsonEnvelopeBody(
  envelope: ValidatedProxyTestEnvelope,
  forceStream: boolean,
): string | undefined {
  if (typeof envelope.rawJsonText === 'string' && envelope.rawJsonText.trim().length > 0) {
    try {
      const parsed = JSON.parse(envelope.rawJsonText);
      return JSON.stringify(applyStreamOverride(parsed, forceStream));
    } catch {
      return envelope.rawJsonText;
    }
  }

  if (envelope.jsonBody !== undefined) {
    return JSON.stringify(applyStreamOverride(envelope.jsonBody, forceStream));
  }

  return JSON.stringify({ stream: forceStream });
}

async function buildUpstreamRequestInit(
  envelope: ValidatedProxyTestEnvelope,
  forceStream: boolean,
): Promise<UndiciRequestInit> {
  const key = envelope.downstreamKeyId === undefined ? null : await getDownstreamApiKeyById(envelope.downstreamKeyId);
  if (envelope.downstreamKeyId !== undefined && !key) throw new UpstreamProxyError(404, { error: { message: '下游密钥不存在', type: 'not_found' } });
  const headers: Record<string, string> = createDefaultHeadersForPath(envelope.path, key?.key ?? config.proxyToken);
  if (envelope.downstreamKeyId === undefined) headers[TESTER_REQUEST_HEADER] = '1';
  if (typeof envelope.forcedChannelId === 'number' && envelope.forcedChannelId > 0) {
    headers[TESTER_FORCED_CHANNEL_HEADER] = String(envelope.forcedChannelId);
  }

  const init: UndiciRequestInit = { method: envelope.method, headers };
  if (headers['x-goog-api-key']) init.redirect = 'error';
  if (envelope.requestKind === 'json') {
    headers['Content-Type'] = 'application/json';
    init.body = serializeJsonEnvelopeBody(envelope, forceStream);
  } else if (envelope.requestKind === 'multipart') {
    const formData = new UndiciFormData();
    for (const [field, value] of Object.entries(envelope.multipartFields || {})) {
      formData.append(field, value);
    }
    for (const file of envelope.multipartFiles || []) {
      const decoded = decodeDataUrl(file.dataUrl);
      const bytes = Uint8Array.from(decoded.buffer);
      formData.append(
        file.field,
        new UndiciFile([bytes], file.name, { type: file.mimeType || decoded.mimeType }),
      );
    }

    init.body = formData;
  }
  return init;
}

export async function openTestProxyResponse(
  envelope: ValidatedProxyTestEnvelope,
  signal?: AbortSignal,
  forceStream = false,
) {
  signal?.throwIfAborted();
  const init = await buildUpstreamRequestInit(envelope, forceStream);
  signal?.throwIfAborted();
  return fetch(`http://127.0.0.1:${config.port}${envelope.path}`, { ...init, signal, redirect: 'error' });
}

async function fetchProxyBuffered(
  envelope: ValidatedProxyTestEnvelope,
  signal?: AbortSignal,
  forceStream = false,
): Promise<unknown> {
  const upstream = await openTestProxyResponse(envelope, signal, forceStream);
  return readTestProxyResponse(envelope, upstream, signal);
}

export async function readTestProxyResponse(
  envelope: ValidatedProxyTestEnvelope,
  upstream: Awaited<ReturnType<typeof openTestProxyResponse>>,
  signal?: AbortSignal,
): Promise<unknown> {
  const contentType = upstream.headers.get('content-type') || '';
  if (upstream.ok && envelope.method === 'GET' && /^\/v1\/files\/[^/?#]+\/content(?:\?.*)?$/.test(envelope.path)) {
    const reader = getRuntimeResponseReader(upstream);
    const chunks: Uint8Array[] = [];
    if (reader) {
      cancelReaderOnAbort(reader, signal);
      try {
        while (true) {
          const part = await reader.read();
          if (part.done) break;
          chunks.push(part.value);
        }
      } finally {
        reader.releaseLock();
      }
    }
    // reader.cancel() 也会让正在等待的 read() 返回 done，不能把已读片段当成完整文件。
    signal?.throwIfAborted();
    const mimeType = contentType.split(';')[0] || 'application/octet-stream';
    const disposition = upstream.headers.get('content-disposition') ?? '';
    const filename = disposition.match(/filename="([^"]*)"/)?.[1] ?? null;
    return { filename, mimeType, data: `data:${mimeType};base64,${Buffer.concat(chunks).toString('base64')}` };
  }
  const text = await readRuntimeResponseText(upstream, { strict: true });

  if (!upstream.ok) {
    throw new UpstreamProxyError(upstream.status, normalizeErrorPayload(text));
  }

  if (contentType.includes('application/json')) {
    try {
      return JSON.parse(text);
    } catch {
      return { raw: text };
    }
  }

  try {
    return JSON.parse(text);
  } catch {
    return { raw: text };
  }
}

export function cleanupExpiredJobs() {
  const now = Date.now();
  for (const [jobId, job] of jobs.entries()) {
    if (job.expiresAt <= now) {
      jobs.delete(jobId);
    }
  }
}

export async function runJob(jobId: string) {
  const job = jobs.get(jobId);
  if (!job || job.status !== 'pending') return;

  const controller = new AbortController();
  job.controller = controller;

  try {
    const result = await fetchProxyBuffered(job.envelope, controller.signal, job.envelope.stream);
    const current = jobs.get(jobId);
    if (!current) return;
    current.controller = null;
    current.status = 'succeeded';
    current.result = result;
    current.updatedAt = Date.now();
    current.expiresAt = current.updatedAt + JOB_TTL_MS;
  } catch (error) {
    const current = jobs.get(jobId);
    if (!current) return;
    current.controller = null;

    if (controller.signal.aborted) {
      current.status = 'cancelled';
      current.error = { error: { message: '测试任务已取消', type: 'cancelled' } };
      current.updatedAt = Date.now();
      current.expiresAt = current.updatedAt + 30_000;
      return;
    }

    current.status = 'failed';
    current.error = error instanceof UpstreamProxyError
      ? error.responsePayload
      : { error: { message: error instanceof Error ? error.message : '代理请求失败', type: 'server_error' } };
    current.updatedAt = Date.now();
    current.expiresAt = current.updatedAt + JOB_TTL_MS;
  }
}

export async function sendBufferedEnvelope(
  envelope: ValidatedProxyTestEnvelope,
  reply: FastifyReply,
  forceStream = false,
  request?: FastifyRequest,
) {
  if (request?.raw.aborted || reply.raw.destroyed) return;
  const controller = new AbortController();
  const abort = () => controller.abort();
  const close = () => { if (!reply.raw.writableEnded) abort(); };
  request?.raw.on('aborted', abort); reply.raw.on('close', close);
  try {
    const data = await fetchProxyBuffered(envelope, controller.signal, forceStream);
    return reply.send(data);
  } catch (error) {
    if (error instanceof UpstreamProxyError) {
      return reply.code(error.statusCode).send(error.responsePayload);
    }
    return reply.code(502).send({
      error: {
        message: error instanceof Error ? error.message : '代理请求失败',
        type: 'server_error',
      },
    });
  } finally {
    request?.raw.off('aborted', abort); reply.raw.off('close', close);
  }
}

export async function sendStreamingEnvelope(
  envelope: ValidatedProxyTestEnvelope,
  request: FastifyRequest,
  reply: FastifyReply,
  forceStream = true,
) {
  if (request.raw.aborted || reply.raw.destroyed) return;
  const controller = new AbortController();
  const abortUpstream = () => {
    try {
      if (!controller.signal.aborted) {
        controller.abort();
      }
    } catch {
      // no-op
    }
  };

  const onClientAborted = () => abortUpstream();
  const onClientClosed = () => {
    if (!reply.raw.writableEnded) abortUpstream();
  };
  const cleanupClientListeners = () => {
    request.raw.off?.('aborted', onClientAborted);
    reply.raw.off?.('close', onClientClosed);
  };

  request.raw.on('aborted', onClientAborted);
  reply.raw.on('close', onClientClosed);

  let upstream;
  try {
    upstream = await openTestProxyResponse(envelope, controller.signal, forceStream);
  } catch (error) {
    cleanupClientListeners();
    if (error instanceof UpstreamProxyError) return reply.code(error.statusCode).send(error.responsePayload);
    return reply.code(502).send({
      error: {
        message: error instanceof Error ? error.message : '代理请求失败',
        type: 'server_error',
      },
    });
  }

  if (!upstream.ok) {
    const text = await readRuntimeResponseText(upstream);
    cleanupClientListeners();
    return reply.code(upstream.status).send(normalizeErrorPayload(text));
  }

  const contentType = upstream.headers.get('content-type') || '';
  const reader = contentType.includes('text/event-stream') ? upstream.body?.getReader() : null;
  if (contentType.includes('text/event-stream') && !reader) {
    cleanupClientListeners();
    return reply.code(502).send({
      error: {
        message: '上游流式响应缺少正文',
        type: 'server_error',
      },
    });
  }

  reply.hijack();
  reply.raw.statusCode = 200;
  reply.raw.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
  reply.raw.setHeader('Cache-Control', 'no-cache, no-transform');
  reply.raw.setHeader('Connection', 'keep-alive');
  reply.raw.setHeader('X-Accel-Buffering', 'no');

  try {
    if (reader) {
      const streamReader = reader;
      cancelReaderOnAbort(streamReader, controller.signal);
      try {
        while (true) {
          const { done, value } = await streamReader.read();
          if (done) break;
          if (value) {
            reply.raw.write(Buffer.from(value));
          }
        }
      } finally {
        try {
          await streamReader.cancel();
        } catch {
          // no-op
        } finally {
          streamReader.releaseLock();
        }
      }
    } else {
      const text = await readRuntimeResponseText(upstream);
      for (const line of text.split(/\r?\n/)) {
        reply.raw.write(`data: ${line}\n`);
      }
      reply.raw.write('\n');
      reply.raw.write('data: [DONE]\n\n');
    }
  } catch (error) {
    if (!reply.raw.writableEnded) {
      const message = JSON.stringify({
        error: { message: error instanceof Error ? error.message : '流式响应已中断', type: 'stream_error' },
      });
      reply.raw.write(`event: error\ndata: ${message}\n\n`);
    }
  } finally {
    cleanupClientListeners();
    if (!reply.raw.writableEnded) {
      reply.raw.end();
    }
  }
}
