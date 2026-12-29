import { z } from 'zod';
import {
  accountIdSchema, accountLoginSchema, accountEditSchema, accountBatchSchema, accountIdentitySchema, accountCoverageSchema,
  identityResultSchema, coverageResultSchema, editResultSchema, loginResultSchema, healthRequestSchema, healthResultSchema,
  balanceResultSchema, manualModelsSchema, accountModelsSchema, balanceSnapshotSchema, balanceConversionsSchema,
} from '../../shared/accountOperations.js';
import { batchResultSchema } from '../../shared/batchWrite.js';
import { trpc } from './trpc.js';

const changeIdentitySchema = accountIdentitySchema.extend({ id: z.int().positive() });
type Service<I extends z.ZodType, O extends z.ZodType> = (input: z.output<I>, ip: string) => Promise<z.output<O>>;

export interface AccountServices {
  login: Service<typeof accountLoginSchema, typeof loginResultSchema>;
  edit: Service<typeof accountEditSchema, typeof editResultSchema>;
  changeIdentity: Service<typeof changeIdentitySchema, typeof identityResultSchema>;
  refreshCoverage: Service<typeof accountCoverageSchema, typeof coverageResultSchema>;
  batch: Service<typeof accountBatchSchema, typeof batchResultSchema>;
  refreshHealth: Service<typeof healthRequestSchema, typeof healthResultSchema>;
  balanceConversions: Service<typeof balanceSnapshotSchema, typeof balanceConversionsSchema>;
  refreshBalance: Service<typeof accountIdSchema, typeof balanceResultSchema>;
  models: Service<typeof accountIdSchema, typeof accountModelsSchema>;
  addModels: Service<typeof manualModelsSchema, typeof accountIdSchema>;
  removeModels: Service<typeof manualModelsSchema, typeof accountIdSchema>;
}

export const accountsRouter = trpc.router({
  login: trpc.procedure.input(accountLoginSchema).output(loginResultSchema)
    .mutation(({ ctx, input }) => ctx.accounts.login(input, ctx.clientIp)),
  edit: trpc.procedure.input(accountEditSchema).output(editResultSchema)
    .mutation(({ ctx, input }) => ctx.accounts.edit(input, ctx.clientIp)),
  changeIdentity: trpc.procedure.input(changeIdentitySchema).output(identityResultSchema)
    .mutation(({ ctx, input }) => ctx.accounts.changeIdentity(input, ctx.clientIp)),
  refreshCoverage: trpc.procedure.input(accountCoverageSchema).output(coverageResultSchema)
    .mutation(({ ctx, input }) => ctx.accounts.refreshCoverage(input, ctx.clientIp)),
  batch: trpc.procedure.input(accountBatchSchema).output(batchResultSchema)
    .mutation(({ ctx, input }) => ctx.accounts.batch(input, ctx.clientIp)),
  refreshHealth: trpc.procedure.input(healthRequestSchema).output(healthResultSchema)
    .mutation(({ ctx, input }) => ctx.accounts.refreshHealth(input, ctx.clientIp)),
  balanceConversions: trpc.procedure.input(balanceSnapshotSchema).output(balanceConversionsSchema)
    .query(({ ctx, input }) => ctx.accounts.balanceConversions(input, ctx.clientIp)),
  refreshBalance: trpc.procedure.input(accountIdSchema).output(balanceResultSchema)
    .mutation(({ ctx, input }) => ctx.accounts.refreshBalance(input, ctx.clientIp)),
  models: trpc.procedure.input(accountIdSchema).output(accountModelsSchema)
    .query(({ ctx, input }) => ctx.accounts.models(input, ctx.clientIp)),
  addModels: trpc.procedure.input(manualModelsSchema).output(accountIdSchema)
    .mutation(({ ctx, input }) => ctx.accounts.addModels(input, ctx.clientIp)),
  removeModels: trpc.procedure.input(manualModelsSchema).output(accountIdSchema)
    .mutation(({ ctx, input }) => ctx.accounts.removeModels(input, ctx.clientIp)),
});
