import { TRPCError } from '@trpc/server';
import { RateLimiterMemory, RateLimiterRes } from 'rate-limiter-flexible';
import { z } from 'zod';
import { batchIdSchema, batchRequestSchema } from '../../shared/batchWrite.js';
import { routeDefaultsSchema } from '../../shared/routeDefaults.js';
import * as contract from '../../shared/routingManagement.js';
import { trpc } from './trpc.js';

function readLimiters({ summaryPoints = 60, listPoints = 60 } = {}) {
  return {
    summary: new RateLimiterMemory({ points: summaryPoints, duration: 60 }),
    list: new RateLimiterMemory({ points: listPoints, duration: 60 }),
  };
}
let limiters = readLimiters();

export function resetTokenRouteReadLimitersForTests(options?: Parameters<typeof readLimiters>[0]) {
  limiters = readLimiters(options);
}

function overview(kind: keyof typeof limiters) {
  return trpc.procedure.input(z.void()).use(async ({ ctx, next }) => {
    try {
      await limiters[kind].consume(ctx.clientIp);
    } catch (error) {
      if (!(error instanceof RateLimiterRes)) throw error;
      ctx.retryAfter?.(Math.max(1, Math.ceil(error.msBeforeNext / 1000)));
      throw new TRPCError({ code: 'TOO_MANY_REQUESTS' });
    }
    return next();
  });
}

// 注册时同时约束服务实现与传输边界。Web 引用 Router 类型时无需加载持久化和代理模块。
const operations = {
  list: [z.void(), contract.routesSchema],
  summary: [z.void(), contract.routeSummariesSchema],
  choices: [z.void(), contract.routeChoicesSchema],
  channels: [batchIdSchema, contract.channelsSchema],
  matchModels: [z.string(), contract.matchesSchema],
  preview: [contract.routePreviewPayloadSchema, contract.previewResultSchema],
  modelDecisions: [contract.modelDecisionsSchema, contract.decisionsSchema],
  scopedDecisions: [contract.scopedDecisionsSchema, contract.scopedDecisionResultSchema],
  decisions: [contract.routeDecisionsSchema, contract.decisionsSchema],
  refreshDecisions: [z.strictObject({}), contract.routeTaskSchema],
  rebuild: [z.strictObject({}), contract.rebuildSchema],
  refreshAndRebuild: [z.strictObject({}), contract.routeTaskSchema],
  clearCooldown: [batchIdSchema, contract.cooldownSchema],
  copy: [batchIdSchema, contract.copiedRouteSchema],
  create: [contract.createRouteSchema, contract.createdRouteSchema],
  update: [contract.updateRouteSchema, contract.routeReceiptSchema],
  remove: [contract.routeVersionSchema, contract.routeReceiptSchema],
  setEnabled: [contract.setRoutesEnabledSchema, contract.routeReceiptSchema],
  createChannels: [contract.createChannelsSchema, contract.createdChannelsSchema],
  updateChannels: [contract.updateChannelsSchema, contract.routeReceiptSchema],
  removeChannel: [contract.removeChannelSchema, contract.routeReceiptSchema],
  retrySync: [batchRequestSchema, contract.retrySyncSchema],
} as const;

type Operations = typeof operations;
type Result<K extends keyof Operations> = z.output<Operations[K][1]>;
export type RouteHandlers = {
  [K in keyof Operations]: (input: z.output<Operations[K][0]>) => Result<K> | Promise<Result<K>>;
};

function procedure<I extends z.ZodType, O extends z.ZodType>([input, output]: readonly [I, O]) {
  return trpc.procedure.input(input).output(output);
}

export const routesRouter = trpc.router({
  defaults: trpc.procedure.input(z.void()).output(routeDefaultsSchema).query(({ ctx }) => ctx.readRouteDefaults()),
  list: overview('list').output(operations.list[1]).query(({ ctx }) => ctx.routes.list()),
  summary: overview('summary').output(operations.summary[1]).query(({ ctx }) => ctx.routes.summary()),
  choices: procedure(operations.choices).query(({ ctx, input }) => ctx.routes.choices(input)),
  channels: procedure(operations.channels).query(({ ctx, input }) => ctx.routes.channels(input)),
  matchModels: procedure(operations.matchModels).mutation(({ ctx, input }) => ctx.routes.matchModels(input)),
  preview: procedure(operations.preview).mutation(({ ctx, input }) => ctx.routes.preview(input)),
  modelDecisions: procedure(operations.modelDecisions).mutation(({ ctx, input }) => ctx.routes.modelDecisions(input)),
  scopedDecisions: procedure(operations.scopedDecisions).mutation(({ ctx, input }) => ctx.routes.scopedDecisions(input)),
  decisions: procedure(operations.decisions).mutation(({ ctx, input }) => ctx.routes.decisions(input)),
  refreshDecisions: procedure(operations.refreshDecisions).mutation(({ ctx, input }) => ctx.routes.refreshDecisions(input)),
  rebuild: procedure(operations.rebuild).mutation(({ ctx, input }) => ctx.routes.rebuild(input)),
  refreshAndRebuild: procedure(operations.refreshAndRebuild).mutation(({ ctx, input }) => ctx.routes.refreshAndRebuild(input)),
  clearCooldown: procedure(operations.clearCooldown).mutation(({ ctx, input }) => ctx.routes.clearCooldown(input)),
  copy: procedure(operations.copy).mutation(({ ctx, input }) => ctx.routes.copy(input)),
  create: procedure(operations.create).mutation(({ ctx, input }) => ctx.routes.create(input)),
  update: procedure(operations.update).mutation(({ ctx, input }) => ctx.routes.update(input)),
  remove: procedure(operations.remove).mutation(({ ctx, input }) => ctx.routes.remove(input)),
  setEnabled: procedure(operations.setEnabled).mutation(({ ctx, input }) => ctx.routes.setEnabled(input)),
  createChannels: procedure(operations.createChannels).mutation(({ ctx, input }) => ctx.routes.createChannels(input)),
  updateChannels: procedure(operations.updateChannels).mutation(({ ctx, input }) => ctx.routes.updateChannels(input)),
  removeChannel: procedure(operations.removeChannel).mutation(({ ctx, input }) => ctx.routes.removeChannel(input)),
  retrySync: procedure(operations.retrySync).mutation(({ ctx, input }) => ctx.routes.retrySync(input)),
});
