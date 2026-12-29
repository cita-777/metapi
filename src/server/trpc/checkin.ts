import type { z } from 'zod';
import { TRPCError } from '@trpc/server';
import { taskReceiptSchema } from '../../shared/adminOverviewContract.js';
import { checkinScheduleResultSchema, checkinScheduleSchema, checkinTriggerSchema } from '../../shared/checkinAdminContracts.js';
import { AdminDiagnostic, trpc } from './trpc.js';

export interface CheckinServices {
  trigger(input: z.output<typeof checkinTriggerSchema>): Promise<z.output<typeof taskReceiptSchema>>;
  saveSchedule(input: z.output<typeof checkinScheduleSchema>, clientIp: string): Promise<z.output<typeof checkinScheduleResultSchema>>;
}

export const checkinRouter = trpc.router({
  trigger: trpc.procedure.input(checkinTriggerSchema).output(taskReceiptSchema)
    .mutation(({ ctx, input }) => ctx.checkin.trigger(input)),
  saveSchedule: trpc.procedure.input(checkinScheduleSchema).output(checkinScheduleResultSchema).mutation(async ({ ctx, input }) => {
    try {
      return await ctx.checkin.saveSchedule(input, ctx.clientIp);
    } catch (error) {
      if (error instanceof Error && 'statusCode' in error && error.statusCode === 400) {
        throw new TRPCError({ code: 'BAD_REQUEST', cause: new AdminDiagnostic('签到排程参数无效') });
      }
      throw new TRPCError({ code: 'INTERNAL_SERVER_ERROR', cause: new AdminDiagnostic('签到排程保存结果未确认', 'unconfirmed') });
    }
  }),
});
