import type { FastifyReply } from 'fastify';
import { mergeProxyUsage, parseProxyUsage, readDirectUsage } from '../../services/proxyUsageParser.js';
import { asRecord, parseJsonSafe } from '../../shared/values.js';
import { createUpstreamStreamCompletion } from '../../transformers/shared/protocolLifecycle.js';
import { createSseBoundaryScanner, parseSseBlock, serializeSse } from '../../transformers/shared/streamEvents.js';
import { getRuntimeResponseReader, type RuntimeResponse } from '../executors/types.js';
import { getCurrentRequestLifecycle, markOriginalStream } from '../logicalRequestLifecycle.js';
import { maskDirectError } from './directUpstream.js';
import { createSurfaceStreamWriter } from './surfaceStreamWriter.js';

export async function forwardCompletionsStream(
  upstream: RuntimeResponse, reply: FastifyReply, expectedChoices: number, tokenValue: string,
) {
  const completion = createUpstreamStreamCompletion('/v1/completions', expectedChoices);
  const reader = getRuntimeResponseReader(upstream);
  const writer = createSurfaceStreamWriter(reply.raw);
  const scan = createSseBoundaryScanner();
  const pending: Uint8Array[] = [];
  const decoder = new TextDecoder();
  let parsedUsage = parseProxyUsage(null);
  let upstreamUsagePresent = false;
  let sawDone = false;
  let failure: string | undefined;
  let interrupted = false;

  // 完整读到一个事件才能分清错误回显和普通回答。异常中断的尾帧只能补用量，不能证明已结束。
  function forwardFrame() {
    const bytes = pending.length === 1 ? pending[0] : Buffer.concat(pending);
    pending.length = 0;
    const raw = decoder.decode(bytes);
    const { event, data } = parseSseBlock(raw);
    const json = data ?? (raw.trimStart().startsWith('{') ? raw : undefined);
    const payload = json && json !== '[DONE]' ? asRecord(parseJsonSafe(json)) : null;
    const failed = payload?.status === 'failed'
      || (!interrupted && completion.observe(payload ?? {}, { event, data: data ?? '' }).isFailureEvent);
    if (failed) failure ??= 'Upstream returned a stream error';
    if (data === '[DONE]' && !interrupted) sawDone = true;
    const type = event || payload?.type;
    if (payload && (failed || !type || type === 'message' || type === 'usage' || Array.isArray(payload.choices))) {
      const usage = readDirectUsage(payload);
      if (usage) {
        parsedUsage = mergeProxyUsage(parsedUsage, usage);
        upstreamUsagePresent = true;
      }
    }
    if (reply.raw.destroyed || reply.raw.writableEnded) return;
    // 普通回答和不完整的 UTF-8 字节保持原样。只有错误回显需要改写。
    if (failed || interrupted || !payload || !data) {
      if (data?.includes('\\') && payload) {
        const safe = maskDirectError(data, tokenValue);
        if (safe !== data) return writer.write(serializeSse(event, safe));
      }
      const safe = maskDirectError(raw, tokenValue);
      if (safe !== raw) return writer.write(safe);
    }
    writer.write(bytes);
  }

  markOriginalStream(reply);
  reply.hijack();
  reply.raw.setHeader('content-type', 'text/event-stream');
  reply.raw.writeHead(200, { 'cache-control': 'no-cache', connection: 'keep-alive' });
  try {
    while (reader) {
      const { done, value } = await reader.read();
      if (done) break;
      let start = 0;
      scan(value, (end) => {
        pending.push(value.subarray(start, end));
        forwardFrame();
        start = end;
      });
      if (start < value.length) pending.push(value.subarray(start));
      await writer.waitForDrain();
    }
    if (pending.length) forwardFrame();
  } catch (error) {
    await reader?.cancel(error).catch(() => undefined);
    interrupted = true;
    if (pending.length) forwardFrame();
  } finally {
    reader?.releaseLock();
  }
  if (!(sawDone ? completion.acceptDone() : completion.confirmed)) {
    failure ??= interrupted ? 'Upstream stream interrupted' : completion.missing;
  }
  getCurrentRequestLifecycle()?.terminate(failure ? 'upstream_error' : 'completed');
  if (!reply.raw.writableEnded && !reply.raw.destroyed) reply.raw.end();
  return { parsedUsage, upstreamUsagePresent, failure, confirmed: !failure };
}
