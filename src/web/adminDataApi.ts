import type { TRPCClient } from '@trpc/client';
import type { AppRouter } from '../server/trpc/router.js';
import type { z } from 'zod';
import * as data from '../shared/adminDataContract.js';
import * as overview from '../shared/adminOverviewContract.js';
import { makeBatchResult, runIdBatches } from '../shared/batchWrite.js';
import type { ApiRequestOptions } from './apiTransport.js';
import { getAuthSession } from './authSession.js';
import { ZOD_RESPONSE_ERROR_MESSAGE } from './domain/errorMessage.js';
import { parseContract } from './domain/operationsContracts.js';
import { TaskUnverifiedError } from './domain/taskSubscription.js';

export type ProxyLogBillingDetails = data.BillingDetails | null;
export type ProxyDebugTraceDetail = z.infer<typeof overview.traceDetailSchema>;
export type ProxyDebugTraceListItem = z.infer<typeof overview.tracesSchema>['items'][number];

type RequestRpc = <T>(options: ApiRequestOptions, call: (client: TRPCClient<AppRouter>) => Promise<T>) => Promise<T>;

export function createAdminDataApi(requestRpc: RequestRpc) {
  async function checkedRpc<T>(
    schema: z.ZodType<T>,
    options: ApiRequestOptions,
    call: (client: TRPCClient<AppRouter>) => Promise<unknown>,
  ) {
    return parseContract(schema, await requestRpc(options, call), ZOD_RESPONSE_ERROR_MESSAGE);
  }

  async function taskReceipt(
    options: ApiRequestOptions,
    submit: (client: TRPCClient<AppRouter>) => Promise<z.infer<typeof overview.taskReceiptSchema>>,
  ) {
    const receipt = overview.taskReceiptSchema.safeParse(await requestRpc(options, submit));
    if (!receipt.success) throw new TaskUnverifiedError();
    return receipt.data;
  }

  return {
    getDashboardSummary: (options: ApiRequestOptions = {}) =>
      checkedRpc(overview.dashboardSummarySchema, options, client => client.dashboard.summary.query()),
    getDashboardInsights: (options: ApiRequestOptions = {}) =>
      checkedRpc(overview.dashboardHistorySchema, options, client => client.dashboard.history.query()),
    getDashboardResourceSummary: (scope: 'all' | 'account' | 'oauth', options: ApiRequestOptions = {}) =>
      checkedRpc(overview.resourceSummarySchema, options, client => client.dashboard.resources.query({ scope })),
    getResourceCounts: (options: ApiRequestOptions = {}) =>
      checkedRpc(overview.resourceCountsSchema, options, client => client.dashboard.counts.query()),
    getRoutingInsights: (scope: 'all' | 'account' | 'oauth', options: ApiRequestOptions = {}) =>
      checkedRpc(overview.routingInsightsSchema, options, client => client.dashboard.routing.query({ scope })),
    getInsightLogs: (query: data.UsageLogQuery, options: ApiRequestOptions = {}) =>
      checkedRpc(data.usageLogPageSchema, options, client => client.usage.page.mutate(query)),
    summarizeUsageLogs: (query: data.UsageLogFilter, options: ApiRequestOptions = {}) =>
      checkedRpc(data.usageLogSummaryResultSchema, options, client => client.usage.summary.mutate(query)),
    getUsageLogClients: (options: ApiRequestOptions = {}) =>
      checkedRpc(overview.logClientsSchema, options, client => client.usage.clients.query()),
    getInsightLogDetail: (id: number, options: ApiRequestOptions = {}) =>
      checkedRpc(data.usageLogDetailSchema, options, client => client.usage.detail.query({ id })),
    getProxyDebugTraces: ({ limit = 100 } = {}, options: ApiRequestOptions = {}) =>
      checkedRpc(overview.tracesSchema, options, client => client.usage.traces.query({ limit })),
    getProxyDebugTraceDetail: (id: number, options: ApiRequestOptions = {}) =>
      checkedRpc(overview.traceDetailSchema, options, client => client.usage.trace.query({ id })),
    getSiteTrend: (days = 7, options: ApiRequestOptions = {}, refresh?: boolean) =>
      checkedRpc(overview.siteStatsSchema, options, client => client.dashboard.sites.query({ days, refresh })),

    search: (query: string, options: ApiRequestOptions = {}) =>
      checkedRpc(data.globalSearchResultSchema, options, client => client.search.mutate({ query, limit: 20 })),

    getEventsQuery: (query: data.EventQuery, options: ApiRequestOptions = {}) =>
      checkedRpc(data.eventPageSchema, options, client => client.messages.events.mutate(query)),
    getAnnouncementsQuery: (query: data.AnnouncementQuery, options: ApiRequestOptions = {}) =>
      checkedRpc(data.announcementPageSchema, options, client => client.messages.announcements.mutate(query)),
    getAnnouncementDetail: (id: number, options: ApiRequestOptions = {}) =>
      checkedRpc(data.announcementSchema, options, client => client.messages.announcement.query({ id })),
    getUnreadCounts: (options: ApiRequestOptions = {}) =>
      checkedRpc(data.unreadCountsSchema, options, client => client.messages.unread.query()),
    markRecordsRead: async (kind: data.RecordKind, ids: number[], options: ApiRequestOptions = {}) => {
      const session = getAuthSession();
      const signal = options.signal ? AbortSignal.any([session.signal, options.signal]) : session.signal;
      const send = async (batch: number[]) => {
        const result = await checkedRpc(data.recordReadResultSchema, { ...options, signal },
          client => client.messages.read.mutate({ kind, ids: batch }));
        try {
          return makeBatchResult(batch, result.items.map(({ id, status }) => status === 'missing'
            ? { id, write: 'failed', sync: 'notRequired', reason: '记录不存在' }
            : { id, write: status === 'marked' ? 'updated' : 'unchanged', sync: 'notRequired' }));
        } catch {
          throw new Error(ZOD_RESPONSE_ERROR_MESSAGE);
        }
      };
      const failedItems: Array<{ id: number; message: string }> = [];
      for await (const batch of runIdBatches(ids, send, signal)) {
        for (const item of batch.items) {
          if (item.write === 'failed') failedItems.push({ id: item.id, message: item.reason });
        }
      }
      return { failedItems };
    },
    markAllRecordsRead: (kind: data.RecordKind, options: ApiRequestOptions = {}) =>
      checkedRpc(data.recordMutationResultSchema, options, client => client.messages.readAll.mutate({ kind })),
    clearRecords: (kind: data.RecordKind, options: ApiRequestOptions = {}) =>
      checkedRpc(data.recordMutationResultSchema, options, client => client.messages.clear.mutate({ kind })),
    syncSiteAnnouncements: (input: data.AnnouncementSyncInput = {}, options: ApiRequestOptions = {}) =>
      taskReceipt(options, client => client.messages.sync.mutate(input)),

    getModelsMarketplace: ({ includePricing }: { includePricing?: boolean; scope?: 'known' } = {}, options: ApiRequestOptions = {}) =>
      checkedRpc(overview.catalogSchema, { timeoutMs: 15_000, ...options }, client => client.catalog.models.query({ includePricing })),
    refreshModels: (options: ApiRequestOptions = {}) =>
      taskReceipt(options, client => client.catalog.refresh.mutate()),
    getModelTokenCandidates: (options: ApiRequestOptions = {}) =>
      checkedRpc(overview.tokenCandidatesSchema, options, client => client.catalog.candidates.query()),
  };
}
