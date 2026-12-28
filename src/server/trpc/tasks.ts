import { TRPCError } from '@trpc/server';
import {
  backgroundTaskWatchSchema,
  backgroundTaskEventSchema,
  type BackgroundTaskEvent,
} from '../../shared/backgroundTaskEvents.js';
import { trpc } from './trpc.js';

export const tasksRouter = trpc.router({
  watch: trpc.procedure
    .input(backgroundTaskWatchSchema)
    .subscription(async function* ({ ctx, input, signal }) {
      // 任务属于整个管理端。先验证可见性，不能通过订阅探测未授权的任务是否存在。
      if (!ctx.canObserveTasks()) throw new TRPCError({ code: 'FORBIDDEN' });
      const { taskId, ...cursor } = input;
      // 读端拉取才放行下一帧。慢连接的合并、日志窗口和终态顺序由任务服务统一维护。
      const stream = new TransformStream<BackgroundTaskEvent, BackgroundTaskEvent>();
      const writer = stream.writable.getWriter();
      const reader = stream.readable.getReader();
      const unsubscribe = ctx.subscribeToBackgroundTask(taskId, event => writer.write(event).catch(() => {}), {
        ...cursor,
        signal,
        onComplete: () => writer.close().catch(() => {}),
      });
      try {
        while (!signal?.aborted) {
          const next = await reader.read();
          if (next.done || signal?.aborted) break;
          if (!ctx.canObserveTasks()) throw new TRPCError({ code: 'FORBIDDEN' });
          yield backgroundTaskEventSchema.parse(next.value);
        }
      } finally {
        unsubscribe();
        await reader.cancel();
        reader.releaseLock();
        writer.releaseLock();
      }
    }),
});
