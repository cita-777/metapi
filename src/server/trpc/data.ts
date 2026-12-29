import { TRPCError } from '@trpc/server';
import { z } from 'zod';
import * as data from '../../shared/adminDataContract.js';
import * as overview from '../../shared/adminOverviewContract.js';
import { AdminDataError, SearchQueueFullError } from '../services/adminDataSupport.js';
import { trpc } from './trpc.js';

type Result<T extends z.ZodType> = Promise<z.output<T>>;
type Scope = z.output<typeof overview.scopeSchema>['scope'];

// Router 的类型会进入 Web 类型检查。这里的边界只依赖可在浏览器使用的契约。
export interface AdminDataServices {
  summary(): Result<typeof overview.dashboardSummarySchema>;
  history(): Result<typeof overview.dashboardHistorySchema>;
  sites(input: z.output<typeof overview.siteStatsQuerySchema>): Result<typeof overview.siteStatsSchema>;
  counts(): Result<typeof overview.resourceCountsSchema>;
  resources(scope: Scope): Result<typeof overview.resourceSummarySchema>;
  routing(scope: Scope): Result<typeof overview.routingInsightsSchema>;
  page(input: data.UsageLogQuery): Promise<data.UsageLogPage>;
  summarize(input: data.UsageLogFilter): Promise<data.UsageLogSummaryResult>;
  detail(id: number): Promise<data.UsageLogDetail | null>;
  export(input: data.UsageLogExport, signal?: AbortSignal): Promise<data.UsageLogExportMetadata>;
  clients(): Result<typeof overview.logClientsSchema>;
  traces(input: { limit: number }): Result<typeof overview.tracesSchema>;
  trace(id: number): Promise<z.output<typeof overview.traceDetailSchema> | null>;
  models(includePricing: boolean): Result<typeof overview.catalogSchema>;
  candidates(): Result<typeof overview.tokenCandidatesSchema>;
  refresh(): z.output<typeof overview.taskReceiptSchema>;
  events(input: data.EventQuery): Result<typeof data.eventPageSchema>;
  announcements(input: data.AnnouncementQuery): Result<typeof data.announcementPageSchema>;
  announcement(id: number): Promise<data.Announcement | null>;
  unread(): Promise<data.UnreadCounts>;
  read(kind: data.RecordKind, input: data.RecordIds): Promise<data.RecordReadResult>;
  readAll(kind: data.RecordKind): Promise<data.RecordMutationResult>;
  clear(kind: data.RecordKind): Promise<data.RecordMutationResult>;
  sync(input: data.AnnouncementSyncInput): z.output<typeof overview.taskReceiptSchema>;
  search(input: data.GlobalSearchQuery, signal?: AbortSignal): Promise<data.GlobalSearchResult>;
}

const procedure = trpc.procedure.use(async ({ next }) => {
  const result = await next();
  if (!result.ok && result.error.cause instanceof AdminDataError) {
    const cause = result.error.cause;
    if (cause instanceof SearchQueueFullError) throw new TRPCError({ code: 'SERVICE_UNAVAILABLE', cause });
    const code = cause.code === 'INVALID_RANGE' || cause.code === 'EXPORT_REJECTED'
      ? 'UNPROCESSABLE_CONTENT' : 'INTERNAL_SERVER_ERROR';
    throw new TRPCError({ code, cause });
  }
  return result;
});

async function required<T>(value: Promise<T | null>) {
  const row = await value;
  if (row == null) throw new TRPCError({ code: 'NOT_FOUND' });
  return row;
}

const record = z.strictObject({ id: data.recordIdSchema });
const kind = z.strictObject({ kind: data.recordKindSchema });

export const dataRouters = {
  dashboard: trpc.router({
    summary: procedure.input(z.void()).output(overview.dashboardSummarySchema).query(({ ctx }) => ctx.data.summary()),
    history: procedure.input(z.void()).output(overview.dashboardHistorySchema).query(({ ctx }) => ctx.data.history()),
    sites: procedure.input(overview.siteStatsQuerySchema).output(overview.siteStatsSchema).query(({ ctx, input }) => ctx.data.sites(input)),
    counts: procedure.input(z.void()).output(overview.resourceCountsSchema).query(({ ctx }) => ctx.data.counts()),
    resources: procedure.input(overview.scopeSchema).output(overview.resourceSummarySchema).query(({ ctx, input }) => ctx.data.resources(input.scope)),
    routing: procedure.input(overview.scopeSchema).output(overview.routingInsightsSchema).query(({ ctx, input }) => ctx.data.routing(input.scope)),
  }),
  // 用户输入的搜索词和导出条件只能进入 POST 正文，不能出现在 URL 或访问日志里。
  usage: trpc.router({
    page: procedure.input(data.usageLogQuerySchema).output(data.usageLogPageSchema).mutation(({ ctx, input }) => ctx.data.page(input)),
    summary: procedure.input(data.usageLogFilterSchema).output(data.usageLogSummaryResultSchema).mutation(({ ctx, input }) => ctx.data.summarize(input)),
    detail: procedure.input(record).output(data.usageLogDetailSchema).query(({ ctx, input }) => required(ctx.data.detail(input.id))),
    export: procedure.input(data.usageLogExportSchema).output(data.usageLogExportMetadataSchema)
      .mutation(({ ctx, input, signal }) => ctx.data.export(input, signal)),
    clients: procedure.input(z.void()).output(overview.logClientsSchema).query(({ ctx }) => ctx.data.clients()),
    traces: procedure.input(overview.tracesQuerySchema).output(overview.tracesSchema).query(({ ctx, input }) => ctx.data.traces(input)),
    trace: procedure.input(record).output(overview.traceDetailSchema).query(({ ctx, input }) => required(ctx.data.trace(input.id))),
  }),
  catalog: trpc.router({
    models: procedure.input(overview.catalogQuerySchema).output(overview.catalogSchema).query(({ ctx, input }) => ctx.data.models(input.includePricing ?? false)),
    candidates: procedure.input(z.void()).output(overview.tokenCandidatesSchema).query(({ ctx }) => ctx.data.candidates()),
    refresh: procedure.input(z.void()).output(overview.taskReceiptSchema).mutation(({ ctx }) => ctx.data.refresh()),
  }),
  messages: trpc.router({
    events: procedure.input(data.eventQuerySchema).output(data.eventPageSchema).mutation(({ ctx, input }) => ctx.data.events(input)),
    announcements: procedure.input(data.announcementQuerySchema).output(data.announcementPageSchema).mutation(({ ctx, input }) => ctx.data.announcements(input)),
    announcement: procedure.input(record).output(data.announcementSchema).query(({ ctx, input }) => required(ctx.data.announcement(input.id))),
    unread: procedure.input(z.void()).output(data.unreadCountsSchema).query(({ ctx }) => ctx.data.unread()),
    read: procedure.input(data.recordReadInputSchema).output(data.recordReadResultSchema)
      .mutation(({ ctx, input }) => ctx.data.read(input.kind, { ids: input.ids })),
    readAll: procedure.input(kind).output(data.recordMutationResultSchema).mutation(({ ctx, input }) => ctx.data.readAll(input.kind)),
    clear: procedure.input(kind).output(data.recordMutationResultSchema).mutation(({ ctx, input }) => ctx.data.clear(input.kind)),
    sync: procedure.input(data.announcementSyncInputSchema).output(overview.taskReceiptSchema).mutation(({ ctx, input }) => ctx.data.sync(input)),
  }),
  search: procedure.input(data.globalSearchQuerySchema).output(data.globalSearchResultSchema).mutation(({ ctx, input, signal }) => ctx.data.search(input, signal)),
};
