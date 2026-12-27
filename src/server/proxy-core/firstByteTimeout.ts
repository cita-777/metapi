import { Headers, Response } from 'undici';
import { cancelReaderOnAbort, withTimeout } from '../shared/async.js';
import type { RuntimeResponse } from './executors/types.js';
import { combineRequestSignal } from './logicalRequestLifecycle.js';

type ObservedResponseMeta = {
  firstByteLatencyMs: number | null;
  timedOutBeforeFirstByte: boolean;
};

const observedResponseMeta = new WeakMap<Response, ObservedResponseMeta>();
const DISPATCH_ABORT_GRACE_MS = 25;

function setObservedResponseMeta<T extends Response>(response: T, meta: ObservedResponseMeta): T {
  observedResponseMeta.set(response, meta);
  return response;
}

function buildFirstByteTimeoutMessage(timeoutMs: number): string {
  const seconds = Math.max(1, Math.round(timeoutMs / 1000));
  return `first byte timeout (${seconds}s)`;
}

function buildObservedTimeoutResponse(timeoutMs: number, source?: RuntimeResponse): RuntimeResponse {
  const response: RuntimeResponse = new Response(buildFirstByteTimeoutMessage(timeoutMs), {
    status: 408,
    headers: { 'content-type': 'text/plain; charset=utf-8' },
  });
  if (source?.aggregateFailure) response.aggregateFailure = source.aggregateFailure;
  return setObservedResponseMeta(response, {
    firstByteLatencyMs: null,
    timedOutBeforeFirstByte: true,
  });
}

async function cancelReaderQuietly(reader: ReadableStreamDefaultReader<Uint8Array>) {
  try {
    await reader.cancel();
  } catch {
    // Ignore cancellation errors from already-closed streams.
  }
  try {
    reader.releaseLock();
  } catch {
    // Ignore release errors from already-released readers.
  }
}

function buildReplayResponse<T extends RuntimeResponse>(
  response: T,
  reader: ReadableStreamDefaultReader<Uint8Array>,
  firstChunk: ReadableStreamReadResult<Uint8Array>,
  signal?: AbortSignal,
): T {
  let firstChunkDelivered = false;
  let readerReleased = false;
  const releaseReader = () => {
    if (readerReleased) return;
    readerReleased = true;
    try {
      reader.releaseLock();
    } catch {
      // Ignore release failures from cancelled/closed readers.
    }
  };

  const stream = new ReadableStream<Uint8Array>({
    async pull(controller) {
      if (!firstChunkDelivered) {
        firstChunkDelivered = true;
        if (firstChunk.done) {
          controller.close();
          releaseReader();
          return;
        }
        controller.enqueue(firstChunk.value);
        return;
      }

      try {
        const next = await reader.read();
        if (next.done) {
          signal?.throwIfAborted();
          controller.close();
          releaseReader();
          return;
        }
        controller.enqueue(next.value);
      } catch (error) {
        controller.error(error);
        releaseReader();
      }
    },
    async cancel(reason) {
      try {
        await reader.cancel(reason);
      } catch {
        // Ignore cancellation failures from already-closed streams.
      }
      releaseReader();
    },
  });

  const replay = new Response(stream, {
    status: response.status,
    statusText: response.statusText,
    headers: new Headers(response.headers),
  }) as T;
  if (response.aggregateFailure) replay.aggregateFailure = response.aggregateFailure;
  return replay;
}

export async function fetchWithObservedFirstByte<T extends Response>(
  dispatch: (signal?: AbortSignal) => Promise<T>,
  options: {
    firstByteTimeoutMs?: number;
    startedAtMs?: number;
  } = {},
): Promise<T> {
  const timeoutMs = Math.max(0, Math.trunc(options.firstByteTimeoutMs ?? 0));
  const startedAtMs = options.startedAtMs ?? Date.now();
  const controller = timeoutMs > 0 ? new AbortController() : null;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let timedOutBeforeFirstByte = false;
  const timeoutSentinel = Symbol('first-byte-timeout');
  const timeoutPromise = timeoutMs > 0
    ? new Promise<typeof timeoutSentinel>((resolve) => {
      timer = setTimeout(() => {
        timedOutBeforeFirstByte = true;
        resolve(timeoutSentinel);
        controller?.abort(new Error(buildFirstByteTimeoutMessage(timeoutMs)));
      }, timeoutMs);
    })
    : null;

  try {
    const signal = combineRequestSignal(controller?.signal);
    const pending = dispatch(signal);
    const dispatched = timeoutPromise
      ? await Promise.race([pending, timeoutPromise])
      : await pending;
    if (dispatched === timeoutSentinel) {
      // 聚合器在中止后才返回已收到的用量。收尾超时或拒绝时仍由下方 catch 返回 408。
      const settled = await withTimeout(() => pending, DISPATCH_ABORT_GRACE_MS, 'dispatch abort timeout');
      return buildObservedTimeoutResponse(timeoutMs, settled) as T;
    }
    const response = dispatched;
    if (!response.body) {
      return setObservedResponseMeta(response, {
        firstByteLatencyMs: Math.max(0, Date.now() - startedAtMs),
        timedOutBeforeFirstByte: false,
      });
    }

    const reader = response.body.getReader() as ReadableStreamDefaultReader<Uint8Array>;
    cancelReaderOnAbort(reader, signal);
    const firstChunk = timeoutPromise
      ? await Promise.race([reader.read(), timeoutPromise])
      : await reader.read();
    if (firstChunk === timeoutSentinel) {
      await cancelReaderQuietly(reader);
      return buildObservedTimeoutResponse(timeoutMs, response) as T;
    }
    if (firstChunk.done && signal?.aborted) {
      reader.releaseLock();
      throw signal.reason;
    }
    return setObservedResponseMeta(buildReplayResponse(response, reader, firstChunk, signal), {
      firstByteLatencyMs: Math.max(0, Date.now() - startedAtMs),
      timedOutBeforeFirstByte: false,
    });
  } catch (error) {
    if (timedOutBeforeFirstByte) {
      return buildObservedTimeoutResponse(timeoutMs) as T;
    }
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

export function getObservedResponseMeta(response: Response | null | undefined): ObservedResponseMeta | null {
  if (!response) return null;
  return observedResponseMeta.get(response) ?? null;
}

export function copyObservedResponseMeta(
  source: Response | null | undefined,
  target: Response,
): void {
  const meta = getObservedResponseMeta(source);
  if (meta) observedResponseMeta.set(target, meta);
}

export function isObservedFirstByteTimeoutResponse(response: Response | null | undefined): boolean {
  return getObservedResponseMeta(response)?.timedOutBeforeFirstByte === true;
}
