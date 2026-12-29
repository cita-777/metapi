import type { z } from 'zod';
import { taskReceiptSchema } from '../../shared/adminOverviewContract.js';
import { checkinTriggerSchema } from '../../shared/checkinAdminContracts.js';
import { trpc } from './trpc.js';

export interface CheckinServices {
  trigger(input: z.output<typeof checkinTriggerSchema>): Promise<z.output<typeof taskReceiptSchema>>;
}

export const checkinRouter = trpc.router({
  trigger: trpc.procedure.input(checkinTriggerSchema).output(taskReceiptSchema)
    .mutation(({ ctx, input }) => ctx.checkin.trigger(input)),
});
