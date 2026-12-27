import type { ProxyRetryReason, RequestBodyMode } from '../../../shared/proxyLogMeta.js';
import type { ProxyDispatchTrace } from '../proxyDispatchTrace.js';
import type { UsageResponseContext } from '../proxyAccounting.js';
import type { ProviderRuntimeDescriptor } from '../providers/types.js';
import { stripTrailingSlashes } from '../../../shared/urlNormalization.js';
import { getContentDecoder, getContentEncodings } from '../../shared/contentEncoding.js';
import {
  brotliDecompressSync,
  gunzipSync,
  inflateSync,
  zstdDecompressSync,
} from 'node:zlib';
import { Readable } from 'node:stream';
import type { ReadableStream as NodeReadableStream } from 'node:stream/web';
import { combineRequestSignal, throwIfRequestTerminated } from '../logicalRequestLifecycle.js';
import {
  Headers,
  Response,
  fetch,
  type RequestInit as UndiciRequestInit,
  type Response as UndiciResponse,
} from 'undici';

export type ProxyRuntimeRequest = {
  retryReason?: ProxyRetryReason;
  requestBody?: RequestBodyMode;
  endpoint: 'chat' | 'messages' | 'responses';
  path: string;
  headers: Record<string, string>;
  body: Record<string, unknown>;
  runtime?: ProviderRuntimeDescriptor;
};

export type RuntimeDispatchInput = {
  dispatchTrace?: ProxyDispatchTrace;
  siteUrl: string;
  request: ProxyRuntimeRequest;
  targetUrl?: string;
  signal?: AbortSignal;
  buildInit: (requestUrl: string, request: ProxyRuntimeRequest) => Promise<UndiciRequestInit> | UndiciRequestInit;
};

export type RuntimeResponse = UndiciResponse & {
  // 仅供本次聚合失败的结算使用，不写入 HTTP 头或正文。
  aggregateFailure?: UsageResponseContext & { upstreamPath: string };
};

export type RuntimeExecutor = {
  dispatch(input: RuntimeDispatchInput): Promise<RuntimeResponse>;
};

export function withRequestBody(
  request: ProxyRuntimeRequest,
  body: Record<string, unknown>,
  headers?: Record<string, string>,
): ProxyRuntimeRequest {
  return {
    ...request,
    headers: headers ? { ...headers } : { ...request.headers },
    body,
  };
}

function buildUpstreamUrl(siteUrl: string, path: string): string {
  const normalizedBase = stripTrailingSlashes(siteUrl);
  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  return `${normalizedBase}${normalizedPath}`;
}

export async function performFetch(
  input: RuntimeDispatchInput,
  request: ProxyRuntimeRequest,
  requestUrl = input.targetUrl || buildUpstreamUrl(input.siteUrl, request.path),
): Promise<RuntimeResponse> {
  const init = await input.buildInit(requestUrl, request);
  const combinedSignal = input.signal && init.signal
    ? AbortSignal.any([input.signal, init.signal as AbortSignal])
    : (input.signal ?? init.signal);
  const options = { ...init, signal: combineRequestSignal(combinedSignal) };
  return input.dispatchTrace
    ? input.dispatchTrace.fetch(request.path, requestUrl, options, request.retryReason, request.requestBody)
    : fetch(requestUrl, options);
}

function hasZstdContentEncoding(contentEncoding: string | null): boolean {
  return getContentEncodings(contentEncoding).some((encoding) => encoding === 'zstd');
}

function getOutermostContentEncoding(contentEncoding: string | null): string | null {
  const encodings = getContentEncodings(contentEncoding);
  return encodings.length > 0 ? encodings[encodings.length - 1] : null;
}

function looksLikeZstdFrame(buffer: Buffer): boolean {
  return buffer.length >= 4
    && buffer[0] === 0x28
    && buffer[1] === 0xb5
    && buffer[2] === 0x2f
    && buffer[3] === 0xfd;
}

function decodeRuntimeResponseBuffer(buffer: Buffer, contentEncoding: string | null): Buffer {
  if (!contentEncoding) return buffer;

  let decoded = buffer;
  const encodings = getContentEncodings(contentEncoding).reverse();

  for (const encoding of encodings) {
    if (encoding === 'zstd') {
      decoded = zstdDecompressSync(decoded);
      continue;
    }
    if (encoding === 'br') {
      decoded = brotliDecompressSync(decoded);
      continue;
    }
    if (encoding === 'gzip' || encoding === 'x-gzip') {
      decoded = gunzipSync(decoded);
      continue;
    }
    if (encoding === 'deflate') {
      decoded = inflateSync(decoded);
      continue;
    }
  }

  return decoded;
}

function decodeRuntimeResponseStream(
  stream: Readable,
  contentEncoding: string | null,
): Readable {
  if (!contentEncoding) return stream;

  let decoded = stream;
  const encodings = getContentEncodings(contentEncoding).reverse();

  for (const encoding of encodings) {
    const createDecoder = getContentDecoder(encoding);
    if (createDecoder) decoded = decoded.pipe(createDecoder());
  }

  return decoded;
}

export async function readRuntimeResponseText(
  response: RuntimeResponse,
  options: { strict?: boolean; preserveUtf8?: boolean } = {},
): Promise<string> {
  throwIfRequestTerminated();
  const contentEncoding = response.headers.get('content-encoding');
  if (!options.preserveUtf8 && !hasZstdContentEncoding(contentEncoding)) {
    return response.text().catch((error) => {
      throwIfRequestTerminated();
      if (options.strict) throw error;
      return '';
    });
  }

  const rawBuffer = Buffer.from(await response.arrayBuffer());
  let decoded: Buffer = rawBuffer;
  if (hasZstdContentEncoding(contentEncoding)) {
    try {
      decoded = decodeRuntimeResponseBuffer(rawBuffer, contentEncoding);
    } catch (error) {
      if (looksLikeZstdFrame(rawBuffer)) {
        if (options.strict) throw error;
        return '';
      }
    }
  }
  // 普通编码由 fetch 解压。原样返回时禁止静默插入替换字符或丢掉 BOM。
  return options.preserveUtf8
    ? new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(decoded)
    : decoded.toString('utf8');
}

function asNodeReadableStream(
  stream: globalThis.ReadableStream<Uint8Array>,
): NodeReadableStream<any> {
  return stream as unknown as NodeReadableStream<any>;
}

function asWebReadableStream(
  stream: NodeReadableStream<any>,
): globalThis.ReadableStream<Uint8Array> {
  return stream as unknown as globalThis.ReadableStream<Uint8Array>;
}

function prependReadableStreamChunks(
  initialChunks: Uint8Array[],
  sourceReader: ReadableStreamDefaultReader<Uint8Array>,
): globalThis.ReadableStream<Uint8Array> {
  const pendingChunks = [...initialChunks];
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      const nextPendingChunk = pendingChunks.shift();
      if (nextPendingChunk) {
        controller.enqueue(nextPendingChunk);
        return;
      }

      const nextChunk = await sourceReader.read();
      if (nextChunk.done) {
        controller.close();
        return;
      }

      controller.enqueue(nextChunk.value);
    },
    cancel(reason) {
      return sourceReader.cancel(reason);
    },
  });
}

// Gemini 预读后发现不是 JSON 数组时，把已解码前缀交回整包读取，不再读取原 response。
export function readRemainingRuntimeText(prefix: Uint8Array[], reader: ReadableStreamDefaultReader<Uint8Array>) {
  return readRuntimeResponseText(new Response(prependReadableStreamChunks(prefix, reader)), { strict: true });
}

async function resolveRuntimeResponseReader(
  sourceReader: ReadableStreamDefaultReader<Uint8Array>,
  contentEncoding: string | null,
): Promise<ReadableStreamDefaultReader<Uint8Array>> {
  const initialChunks: Uint8Array[] = [];
  let probeBuffer = Buffer.alloc(0);

  while (probeBuffer.length < 4) {
    const nextChunk = await sourceReader.read();
    if (nextChunk.done) {
      break;
    }
    if (nextChunk.value.byteLength === 0) {
      continue;
    }

    initialChunks.push(nextChunk.value);
    probeBuffer = Buffer.concat([probeBuffer, Buffer.from(nextChunk.value)]);
  }

  if (initialChunks.length === 0) {
    return sourceReader;
  }

  const reconstructedBody = prependReadableStreamChunks(initialChunks, sourceReader);
  const outermostEncoding = getOutermostContentEncoding(contentEncoding);
  if (outermostEncoding === 'zstd' && !looksLikeZstdFrame(probeBuffer)) {
    return reconstructedBody.getReader();
  }

  const decoded = decodeRuntimeResponseStream(
    Readable.fromWeb(asNodeReadableStream(reconstructedBody)),
    contentEncoding,
  );
  return asWebReadableStream(Readable.toWeb(decoded)).getReader();
}

export function getRuntimeResponseReader(
  response: RuntimeResponse,
): ReadableStreamDefaultReader<Uint8Array> | undefined {
  const body = response.body as globalThis.ReadableStream<Uint8Array> | null | undefined;
  if (!body) return undefined;

  const contentEncoding = response.headers.get('content-encoding');
  if (!hasZstdContentEncoding(contentEncoding)) {
    return body.getReader();
  }

  const sourceReader = body.getReader();
  let resolvedReaderPromise: Promise<ReadableStreamDefaultReader<Uint8Array>> | null = null;
  const ensureResolvedReader = () => {
    if (!resolvedReaderPromise) {
      resolvedReaderPromise = resolveRuntimeResponseReader(sourceReader, contentEncoding);
    }
    return resolvedReaderPromise;
  };

  // Keep the public API synchronous while delaying the zstd probe until the first read.
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      const reader = await ensureResolvedReader();
      const nextChunk = await reader.read();
      if (nextChunk.done) {
        controller.close();
        return;
      }

      controller.enqueue(nextChunk.value);
    },
    async cancel(reason) {
      if (!resolvedReaderPromise) {
        await sourceReader.cancel(reason);
        return;
      }

      const reader = await resolvedReaderPromise.catch(() => sourceReader);
      await reader.cancel(reason);
    },
  }).getReader();
}

export async function materializeErrorResponse(
  response: RuntimeResponse,
): Promise<RuntimeResponse> {
  if (response.ok) return response;
  const text = await readRuntimeResponseText(response);
  const headers = new Headers(response.headers);
  headers.delete('content-encoding');
  headers.delete('content-length');
  return new Response(text, {
    status: response.status,
    headers,
  });
}
