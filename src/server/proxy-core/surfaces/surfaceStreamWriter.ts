import { once } from 'node:events';
import type { FastifyReply } from 'fastify';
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
