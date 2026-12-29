import { TRPCError } from '@trpc/server';
import type { z } from 'zod';
import { oauthCommands as commands } from '../../shared/oauthOperations.js';
import {
  oauthSessionEventSchema, oauthSessionSubscriptionSchema, type OAuthSessionEvent, type OAuthSessionSnapshot,
} from '../../shared/oauthSession.js';
import { trpc } from './trpc.js';

type Commands = typeof commands;
export type OAuthServices = {
  [K in keyof Commands]: (input: z.output<Commands[K]['input']>) => Promise<z.output<Commands[K]['output']>>;
} & {
  watch(sessionId: string, listener: (event: OAuthSessionEvent) => Promise<void>, signal?: AbortSignal): () => void;
  read(sessionId: string): Promise<OAuthSessionSnapshot | null>;
};

export const oauthRouter = trpc.router({
  prepareIdentity: trpc.procedure.input(commands.prepareIdentity.input).output(commands.prepareIdentity.output)
    .mutation(({ ctx, input }) => ctx.oauth.prepareIdentity(input)),
  confirmIdentity: trpc.procedure.input(commands.confirmIdentity.input).output(commands.confirmIdentity.output)
    .mutation(({ ctx, input }) => ctx.oauth.confirmIdentity(input)),
  updateProxy: trpc.procedure.input(commands.updateProxy.input).output(commands.updateProxy.output)
    .mutation(({ ctx, input }) => ctx.oauth.updateProxy(input)),
  refreshQuota: trpc.procedure.input(commands.refreshQuota.input).output(commands.refreshQuota.output)
    .mutation(({ ctx, input }) => ctx.oauth.refreshQuota(input)),
  import: trpc.procedure.input(commands.import.input).output(commands.import.output)
    .mutation(({ ctx, input }) => ctx.oauth.import(input)),
  createUnit: trpc.procedure.input(commands.createUnit.input).output(commands.createUnit.output)
    .mutation(({ ctx, input }) => ctx.oauth.createUnit(input)),
  updateUnit: trpc.procedure.input(commands.updateUnit.input).output(commands.updateUnit.output)
    .mutation(({ ctx, input }) => ctx.oauth.updateUnit(input)),
  deleteUnit: trpc.procedure.input(commands.deleteUnit.input).output(commands.deleteUnit.output)
    .mutation(({ ctx, input }) => ctx.oauth.deleteUnit(input)),
  watch: trpc.procedure.input(oauthSessionSubscriptionSchema).subscription(async function* ({ ctx, input, signal }) {
    if (!ctx.canObserveTasks()) throw new TRPCError({ code: 'FORBIDDEN' });
    const { sessionId } = input;
    let revision = input.afterRevision ?? 0;
    const stream = new TransformStream<OAuthSessionEvent, OAuthSessionEvent>();
    const writer = stream.writable.getWriter();
    const reader = stream.readable.getReader();
    const stop = ctx.oauth.watch(sessionId, event => writer.write(event).catch(() => {}), signal);
    const cancel = () => { void reader.cancel(); };
    signal?.addEventListener('abort', cancel, { once: true });
    try {
      while (!signal?.aborted) {
        const next = await reader.read();
        if (signal?.aborted || next.done) break;
        if (!ctx.canObserveTasks()) throw new TRPCError({ code: 'FORBIDDEN' });
        // 排队期间可能发生了换绑或停用。送出前复核最新身份，绝不把回调时的恢复提示直接重放。
        const session = await ctx.oauth.read(sessionId);
        if (signal?.aborted || !ctx.canObserveTasks()) break;
        if (!session) {
          yield oauthSessionEventSchema.parse({ type: 'not_found' });
          break;
        }
        const terminal = session.status === 'success' || session.status === 'error';
        if (terminal || session.revision > revision) {
          revision = session.revision;
          yield oauthSessionEventSchema.parse({ type: 'snapshot', session });
        }
        if (terminal) break;
      }
    } finally {
      signal?.removeEventListener('abort', cancel);
      stop();
      await reader.cancel();
      reader.releaseLock();
      writer.releaseLock();
    }
  }),
});
