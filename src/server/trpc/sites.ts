import { TRPCError } from '@trpc/server';
import type { z } from 'zod';
import { batchOutcomeSchema, batchResultSchema, type BatchOutcome, type BatchResult } from '../../shared/batchWrite.js';
import { replaceSiteModelsSchema, siteBatchSchema, siteIdSchema, siteModelsSchema } from '../../shared/siteOperations.js';
import { trpc } from './trpc.js';

export interface SiteServices {
  remove(id: number): Promise<BatchOutcome>;
  batch(ids: number[], action: z.output<typeof siteBatchSchema>['action']): Promise<BatchResult>;
  readModels(id: number, source: 'disabled' | 'available'): Promise<z.output<typeof siteModelsSchema> | null>;
  replaceDisabledModels(id: number, models: string[], ordinaryOnly: boolean): Promise<boolean | null>;
}

function siteModels(source: 'disabled' | 'available') {
  return trpc.procedure.input(siteIdSchema).output(siteModelsSchema).query(async ({ ctx, input }) => {
    const result = await ctx.sites.readModels(input.id, source);
    if (!result) throw new TRPCError({ code: 'NOT_FOUND' });
    return result;
  });
}

export const sitesRouter = trpc.router({
  remove: trpc.procedure.input(siteIdSchema).output(batchOutcomeSchema)
    .mutation(({ ctx, input }) => ctx.sites.remove(input.id)),
  batch: trpc.procedure.input(siteBatchSchema).output(batchResultSchema)
    .mutation(({ ctx, input }) => ctx.sites.batch(input.ids, input.action)),
  disabledModels: siteModels('disabled'),
  availableModels: siteModels('available'),
  replaceDisabledModels: trpc.procedure.input(replaceSiteModelsSchema).output(siteModelsSchema).mutation(async ({ ctx, input }) => {
    const { siteId, scope } = input;
    const models = [...new Set(input.models)];
    const saved = await ctx.sites.replaceDisabledModels(siteId, models, scope === 'ordinary');
    if (saved == null) throw new TRPCError({ code: 'NOT_FOUND' });
    if (!saved) throw new TRPCError({ code: 'CONFLICT' });
    return { siteId, models };
  }),
});
