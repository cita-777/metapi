import { z } from 'zod';
import * as keys from '../../shared/keyAdminContracts.js';
import { keyProcedure, type Operation } from './keyProcedure.js';
import { trpc } from './trpc.js';

export interface DownstreamKeyServices {
  list(): Promise<z.output<typeof keys.downstreamListResult>>;
  readSecret: Operation<typeof keys.downstreamKeyTargetSchema, typeof keys.keySecretSchema>;
  create: Operation<typeof keys.downstreamCreate, typeof keys.maskedDownstreamKeySchema>;
  edit: Operation<typeof keys.downstreamEdit, typeof keys.maskedDownstreamKeySchema>;
  batch: Operation<typeof keys.downstreamKeyBatchSchema, typeof keys.keyBatchResultSchema>;
  summary: Operation<typeof keys.keySummaryInput, typeof keys.keySummaryResult>;
  trend: Operation<typeof keys.keyTrendInput, typeof keys.keyTrendResult>;
}

export const downstreamKeysRouter = trpc.router({
  list: keyProcedure.input(z.void()).output(keys.downstreamListResult)
    .query(({ ctx }) => ctx.downstreamKeys.list()),
  readSecret: keyProcedure.input(keys.downstreamKeyTargetSchema).output(keys.keySecretSchema)
    .mutation(({ ctx, input }) => ctx.downstreamKeys.readSecret(input)),
  create: keyProcedure.input(keys.downstreamCreate).output(keys.maskedDownstreamKeySchema)
    .mutation(({ ctx, input }) => ctx.downstreamKeys.create(input)),
  edit: keyProcedure.input(keys.downstreamEdit).output(keys.maskedDownstreamKeySchema)
    .mutation(({ ctx, input }) => ctx.downstreamKeys.edit(input)),
  batch: keyProcedure.input(keys.downstreamKeyBatchSchema).output(keys.keyBatchResultSchema)
    .mutation(({ ctx, input, signal }) => ctx.downstreamKeys.batch(input, signal)),
  summary: keyProcedure.input(keys.keySummaryInput).output(keys.keySummaryResult)
    .query(({ ctx, input }) => ctx.downstreamKeys.summary(input)),
  trend: keyProcedure.input(keys.keyTrendInput).output(keys.keyTrendResult)
    .query(({ ctx, input }) => ctx.downstreamKeys.trend(input)),
});
