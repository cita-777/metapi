import { TRPCError } from '@trpc/server';
import type { z } from 'zod';
import {
  playgroundCancellationSchema, playgroundLookupSchema, playgroundRequestSchema,
  playgroundSnapshotSchema, playgroundSubscriptionSchema,
} from '../../shared/playgroundJobs.js';
import {
  playgroundCreatedSchema, playgroundDetailSchema, playgroundFrameSchema, playgroundOutcomeSchema,
  type PlaygroundSnapshot,
} from '../../shared/playgroundResults.js';
import { trpc } from './trpc.js';

type Request = z.output<typeof playgroundRequestSchema>;
type Frame = z.input<typeof playgroundFrameSchema>;

export interface PlaygroundServices {
  run(input: Request, signal?: AbortSignal, emit?: (event: Frame) => Promise<void>): Promise<z.input<typeof playgroundOutcomeSchema>>;
  start(input: Request): z.input<typeof playgroundCreatedSchema>;
  read(input: z.output<typeof playgroundLookupSchema>): z.input<typeof playgroundDetailSchema>;
  cancel(input: z.output<typeof playgroundCancellationSchema>): PlaygroundSnapshot;
  subscribe(
    input: z.output<typeof playgroundSubscriptionSchema>, signal: AbortSignal,
    send: (snapshot: PlaygroundSnapshot) => void, complete: () => void,
  ): () => void;
}

export const playgroundRouter = trpc.router({
  run: trpc.procedure.input(playgroundRequestSchema.refine(body => !body.jobMode && !body.stream))
    .output(playgroundOutcomeSchema).mutation(({ ctx, input, signal }) => ctx.playground.run(input, signal)),
  start: trpc.procedure.input(playgroundRequestSchema).output(playgroundCreatedSchema)
    .mutation(({ ctx, input }) => ctx.playground.start(input)),
  read: trpc.procedure.input(playgroundLookupSchema).output(playgroundDetailSchema)
    .query(({ ctx, input }) => ctx.playground.read(input)),
  cancel: trpc.procedure.input(playgroundCancellationSchema).output(playgroundSnapshotSchema)
    .mutation(({ ctx, input }) => ctx.playground.cancel(input)),

  watch: trpc.procedure.input(playgroundSubscriptionSchema).subscription(async function* ({ ctx, input, signal }) {
    if (!ctx.canObserveTasks()) throw new TRPCError({ code: 'FORBIDDEN' });
    const controller = new AbortController();
    const connection = signal ? AbortSignal.any([signal, controller.signal]) : controller.signal;
    let unsubscribe: (() => void) | undefined;
    // 作业只发布创建和终态两帧，结果正文按需另读。已看过终态的订阅也要结束。
    const stream = new ReadableStream<PlaygroundSnapshot>({
      start(sink) {
        unsubscribe = ctx.playground.subscribe(input, connection, value => sink.enqueue(value), () => sink.close());
      },
    });
    const reader = stream.getReader();
    const stop = () => { void reader.cancel(); };
    connection.addEventListener('abort', stop, { once: true });
    try {
      while (!connection.aborted) {
        const next = await reader.read();
        if (next.done || connection.aborted) break;
        if (!ctx.canObserveTasks()) throw new TRPCError({ code: 'FORBIDDEN' });
        yield playgroundSnapshotSchema.parse(next.value);
      }
    } finally {
      connection.removeEventListener('abort', stop);
      unsubscribe?.();
      controller.abort();
      reader.releaseLock();
    }
  }),

  // 此订阅会执行一次真实请求，只接受 POST。断开后中止执行，不允许客户端自动重连。
  stream: trpc.procedure.input(playgroundRequestSchema.refine(body => body.stream && !body.jobMode))
    .subscription(async function* ({ ctx, input, signal }) {
      if (!ctx.canObserveTasks()) throw new TRPCError({ code: 'FORBIDDEN' });
      const controller = new AbortController();
      const connection = signal ? AbortSignal.any([signal, controller.signal]) : controller.signal;
      const output = new TransformStream<Frame, Frame>();
      const writer = output.writable.getWriter();
      const reader = output.readable.getReader();
      const send = (event: Frame) => writer.write(event);
      const produce = async () => {
        try {
          const { status, result } = await ctx.playground.run(input, connection, send);
          // 请求了流式但上游返回完整 JSON。
          if (result !== null) await send({ type: 'event', payload: result });
          await send({ type: 'end', status });
          await writer.close();
        } catch (error) {
          await writer.abort(error);
        }
      };
      const pending = produce();
      try {
        while (!connection.aborted) {
          const next = await reader.read();
          if (next.done || connection.aborted) break;
          if (!ctx.canObserveTasks()) throw new TRPCError({ code: 'FORBIDDEN' });
          yield playgroundFrameSchema.parse(next.value);
        }
      } finally {
        controller.abort();
        await reader.cancel().catch(() => {});
        await pending;
        reader.releaseLock();
        writer.releaseLock();
      }
    }),
});
