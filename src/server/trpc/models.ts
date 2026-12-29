import { TRPCError } from '@trpc/server';
import { z } from 'zod';
import { trpc } from './trpc.js';

const probeInput = z.strictObject({ accountId: z.int().positive().optional() });
const probeTask = z.strictObject({ taskId: z.uuid() });
const probeSubmission = probeTask.extend({ reused: z.boolean() });

interface ProbeCommands {
  queueModelAvailabilityProbeTask(input: z.infer<typeof probeInput>): z.infer<typeof probeSubmission>;
  cancelModelAvailabilityProbeTask(taskId: string): boolean;
}

// 由服务启动入口注入。Web 只依赖 Router 类型，不能沿导入链加载数据库或探测实现。
let probes: ProbeCommands | undefined;
export function registerModelProbeCommands(commands: ProbeCommands) {
  probes = commands;
}

const modelCommand = trpc.procedure.use(({ next }) => {
  if (!probes) throw new TRPCError({ code: 'SERVICE_UNAVAILABLE' });
  return next({ ctx: { probes } });
});

export const modelsRouter = trpc.router({
  probe: modelCommand
    .input(probeInput)
    .output(probeSubmission)
    .mutation(({ ctx, input }) => {
      try {
        return ctx.probes.queueModelAvailabilityProbeTask(input);
      } catch (error) {
        if (error instanceof Error && 'statusCode' in error && error.statusCode === 503) {
          throw new TRPCError({ code: 'SERVICE_UNAVAILABLE' });
        }
        throw new TRPCError({ code: 'INTERNAL_SERVER_ERROR' });
      }
    }),

  cancelProbe: modelCommand
    .input(probeTask)
    .output(probeTask.extend({ cancellationRequested: z.literal(true) }))
    .mutation(({ ctx, input }) => {
      if (!ctx.probes.cancelModelAvailabilityProbeTask(input.taskId)) throw new TRPCError({ code: 'NOT_FOUND' });
      // 请求中止不代表工作已结束。已开始的写入及最终结果仍由 tasks.watch 交付。
      return { taskId: input.taskId, cancellationRequested: true as const };
    }),
});
