import { getDownstreamApiKeyById } from './downstreamApiKeyService.js';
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

export const JOB_TTL_MS = 10 * 60 * 1000;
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
  constructor(readonly statusCode: number) {
    super(`上游请求失败（HTTP ${statusCode}）`);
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
  if (envelope.downstreamKeyId !== undefined && !key) throw new UpstreamProxyError(404);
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
    throw new UpstreamProxyError(upstream.status);
  }

  try {
    return JSON.parse(text);
  } catch {
    return { raw: text };
  }
}
