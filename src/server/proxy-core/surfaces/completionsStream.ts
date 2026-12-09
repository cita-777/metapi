import type { FastifyReply } from 'fastify';
import { errorMessage } from '../../shared/errors.js';
import { hasProxyUsagePayload, mergeProxyUsage, parseProxyUsage, pullSseDataEvents } from '../../services/proxyUsageParser.js';
import { getRuntimeResponseReader, type RuntimeResponse } from '../executors/types.js';
import { createSurfaceStreamWriter } from './surfaceStreamWriter.js';

export async function forwardCompletionsStream(upstream: RuntimeResponse, reply: FastifyReply) {
  reply.hijack();
  reply.raw.setHeader('content-type', 'text/event-stream');
  reply.raw.writeHead(200, { 'cache-control': 'no-cache', connection: 'keep-alive' });

  const reader = getRuntimeResponseReader(upstream);
  const decoder = new TextDecoder();
  let rest = '';
  let parsedUsage = parseProxyUsage(null);
  let upstreamUsagePresent = false;

  function consume(chunk: string) {
    const pulled = pullSseDataEvents(rest + chunk);
    rest = pulled.rest;
    for (const data of pulled.events) {
      let payload: unknown;
      try {
        payload = JSON.parse(data);
      } catch {
        continue;
      }
      if (!hasProxyUsagePayload(payload)) continue;
      upstreamUsagePresent = true;
      parsedUsage = mergeProxyUsage(parsedUsage, parseProxyUsage(payload));
    }
  }

  try {
    if (reader) {
      const writer = createSurfaceStreamWriter(reply.raw);
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        consume(decoder.decode(value, { stream: true }));
        writer.write(value);
        await writer.waitForDrain();
      }
      consume(decoder.decode() + '\n\n');
    }
    return { parsedUsage, upstreamUsagePresent };
  } catch (error) {
    await reader?.cancel(error).catch(() => undefined);
    return { parsedUsage, upstreamUsagePresent, failure: errorMessage(error, 'upstream stream interrupted') };
  } finally {
    reader?.releaseLock();
    if (!reply.raw.writableEnded && !reply.raw.destroyed) reply.raw.end();
  }
}
