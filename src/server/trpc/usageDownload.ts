import { Readable } from 'node:stream';
import { TRPCError } from '@trpc/server';
import type { FastifyInstance, FastifyReply } from 'fastify';
import { prepareUsageLogExport } from '../services/proxyLogQueryService.js';
import type { AdminDataServices } from './data.js';

// 同一个 POST 交付 CSV。只有 tRPC 完成鉴权、参数及输出校验后才替换本次响应的正文。
// 不保存跨请求票据，不增加可自行指定查询条件的 HTTP 路径。
export function registerUsageDownload(app: FastifyInstance) {
  const downloads = new WeakMap<FastifyReply, Awaited<ReturnType<typeof prepareUsageLogExport>>>();
  app.addHook('onSend', async (_request, reply, payload) => {
    const file = downloads.get(reply);
    if (!file) return payload;
    downloads.delete(reply);
    if (!(payload instanceof Response) || !payload.ok) {
      await file.csv.return(undefined);
      return payload;
    }
    await payload.body?.cancel();
    reply.type('text/csv; charset=utf-8')
      .header('cache-control', 'private, no-store, no-transform')
      .header('content-disposition', 'attachment; filename="metapi-usage.csv"')
      .header('x-export-count', file.count).header('x-export-limit', file.limit)
      .header('x-export-from', file.from).header('x-export-to', file.to)
      .header('x-export-timezone', file.timezone).header('x-export-maximum-id', file.maxId)
      .header('x-export-currency', file.currency);
    return Readable.from(file.csv);
  });

  return (reply: FastifyReply, authorized: () => boolean): AdminDataServices['export'] => async (input, signal) => {
    if (!authorized()) throw new TRPCError({ code: 'FORBIDDEN' });
    const closed = new AbortController();
    reply.raw.once('close', () => closed.abort());
    const lifetime = signal ? AbortSignal.any([signal, closed.signal]) : closed.signal;
    const file = await prepareUsageLogExport(input, lifetime);
    if (!authorized()) {
      await file.csv.return(undefined);
      throw new TRPCError({ code: 'FORBIDDEN' });
    }
    downloads.set(reply, file);
    const { csv: _csv, ...metadata } = file;
    return metadata;
  };
}
