import { z } from 'zod';
import * as keys from '../../shared/keyAdminContracts.js';
import { taskReceiptSchema } from '../../shared/adminOverviewContract.js';
import { keyProcedure, type Operation } from './keyProcedure.js';
import { trpc } from './trpc.js';

export interface AccountTokenServices {
  list: Operation<typeof keys.accountTokenListSchema, typeof keys.tokenListResult>;
  groups: Operation<typeof keys.tokenOwnerSchema, typeof keys.tokenGroups>;
  readSecret: Operation<typeof keys.accountTokenTargetSchema, typeof keys.keySecretSchema>;
  setDefault: Operation<typeof keys.accountTokenTargetSchema, typeof keys.committedToken>;
  save: Operation<typeof keys.accountTokenSaveSchema, typeof keys.tokenSaveResult>;
  edit: Operation<typeof keys.accountTokenEditSchema, typeof keys.tokenEditResult>;
  reassign: Operation<typeof keys.accountTokenReassignSchema, typeof keys.tokenReassignResult>;
  createUpstream: Operation<typeof keys.upstreamTokenCreateSchema, typeof keys.upstreamCreateResult>;
  manageOpenRouterKeys: Operation<typeof keys.openRouterCommand, typeof keys.openRouterResult>;
  batch: Operation<typeof keys.accountTokenBatchSchema, typeof keys.keyBatchResultSchema>;
  refreshCoverage: Operation<typeof keys.tokenOwnerSchema, typeof keys.tokenCoverage>;
  sync: Operation<typeof keys.tokenOwnerSchema, typeof keys.singleTokenSyncResult>;
  syncAll(): z.output<typeof taskReceiptSchema>;
}

export const accountTokensRouter = trpc.router({
  list: keyProcedure.input(keys.accountTokenListSchema).output(keys.tokenListResult)
    .query(({ ctx, input }) => ctx.accountTokens.list(input)),
  groups: keyProcedure.input(keys.tokenOwnerSchema).output(keys.tokenGroups)
    .query(({ ctx, input }) => ctx.accountTokens.groups(input)),
  readSecret: keyProcedure.input(keys.accountTokenTargetSchema).output(keys.keySecretSchema)
    .mutation(({ ctx, input }) => ctx.accountTokens.readSecret(input)),
  setDefault: keyProcedure.input(keys.accountTokenTargetSchema).output(keys.committedToken)
    .mutation(({ ctx, input }) => ctx.accountTokens.setDefault(input)),
  save: keyProcedure.input(keys.accountTokenSaveSchema).output(keys.tokenSaveResult)
    .mutation(({ ctx, input }) => ctx.accountTokens.save(input)),
  edit: keyProcedure.input(keys.accountTokenEditSchema).output(keys.tokenEditResult)
    .mutation(({ ctx, input }) => ctx.accountTokens.edit(input)),
  reassign: keyProcedure.input(keys.accountTokenReassignSchema).output(keys.tokenReassignResult)
    .mutation(({ ctx, input }) => ctx.accountTokens.reassign(input)),
  createUpstream: keyProcedure.input(keys.upstreamTokenCreateSchema).output(keys.upstreamCreateResult)
    .mutation(({ ctx, input }) => ctx.accountTokens.createUpstream(input)),
  openRouter: keyProcedure.input(keys.openRouterCommand).output(keys.openRouterResult)
    .mutation(({ ctx, input }) => ctx.accountTokens.manageOpenRouterKeys(input)),
  batch: keyProcedure.input(keys.accountTokenBatchSchema).output(keys.keyBatchResultSchema)
    .mutation(({ ctx, input, signal }) => ctx.accountTokens.batch(input, signal)),
  refreshCoverage: keyProcedure.input(keys.tokenOwnerSchema).output(keys.tokenCoverage)
    .mutation(({ ctx, input }) => ctx.accountTokens.refreshCoverage(input)),
  sync: keyProcedure.input(keys.tokenOwnerSchema).output(keys.singleTokenSyncResult)
    .mutation(({ ctx, input }) => ctx.accountTokens.sync(input)),
  syncAll: keyProcedure.input(z.strictObject({})).output(taskReceiptSchema)
    .mutation(({ ctx }) => ctx.accountTokens.syncAll()),
});
