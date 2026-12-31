import { once } from 'node:events';
import { TextDecoder } from 'node:util';
import type { FastifyReply } from 'fastify';
import type { getRuntimeResponseReader } from '../executors/types.js';
import { combineRequestSignal, LogicalRequestError } from '../logicalRequestLifecycle.js';

/** 对 Node 响应和 Fastify 的流式 inject 都以 write()/drain 作为下次读取的边界。 */
export function createSurfaceStreamWriter(raw: FastifyReply['raw']) {
  const closed = new AbortController();
  const signal = combineRequestSignal(closed.signal);
  let needsDrain = false;
  const onDrain = () => { needsDrain = false; };
  raw.on('drain', onDrain);
  raw.once('close', () => {
    raw.off('drain', onDrain);
    closed.abort(new LogicalRequestError('client_abort'));
  });
  return {
    write(chunk: string | Uint8Array) {
      if (!raw.write(chunk)) needsDrain = true;
    },
    async waitForDrain() {
      signal?.throwIfAborted();
      if (needsDrain) await once(raw, 'drain', { signal });
    },
  };
}

/** 每次只从同一个上游读取一次，调试记录复用送去转换的字节。 */
export function createSurfaceStreamReader(
  source: ReturnType<typeof getRuntimeResponseReader>,
  waitForDrain: () => Promise<void> | undefined,
  capture = false,
) {
  const decoder = capture ? new TextDecoder() : undefined;
  let text = '';
  return {
    reader: source && {
      async read() {
        await waitForDrain();
        const result = await source.read();
        if (decoder && result.value) text += decoder.decode(result.value, { stream: true });
        return result;
      },
      cancel: (reason?: unknown) => source.cancel(reason),
      releaseLock: () => source.releaseLock(),
    },
    capturedText: () => text + (decoder?.decode() ?? ''),
  };
}
