import { TRPCError } from '@trpc/server';
import type { FastifyRequest, FastifyReply } from 'fastify';
import { announcementSyncResultSchema } from '../../shared/adminDataContract.js';
import { createRateLimitCheck } from '../middleware/requestRateLimit.js';
import { startBackgroundTask } from '../services/backgroundTaskService.js';
import { readDashboardResourceSummary, readResourceCounts } from '../services/dashboardResourceSummary.js';
import { getDashboardInsightsSnapshot, getDashboardSummarySnapshot } from '../services/dashboardSnapshotService.js';
import { getSiteStatsSnapshot } from '../services/siteStatsSnapshotService.js';
import { toRoundedMicroNumber } from '../services/statsShared.js';
import { readRoutingInsights } from '../services/routingInsightsService.js';
import { readModelTokenCandidates } from '../services/modelTokenCandidates.js';
import { getKnownModelsMarketplace } from '../services/knownModelsMarketplaceService.js';
import { getDownstreamRoutingPolicy } from '../services/downstreamPolicyService.js';
import { tokenRouter } from '../services/tokenRouter.js';
import { queueModelRefreshAndRouteRebuild } from '../services/routeRefreshWorkflow.js';
import { queryGlobalSearch } from '../services/globalSearchService.js';
import { getProxyDebugTraceDetail, listProxyDebugTraces } from '../services/proxyDebugTraceStore.js';
import { getInsightLogDetail, listLogClients, queryUsageLogs, summarizeUsageLogs } from '../services/proxyLogQueryService.js';
import { containsModelCredential, sanitizeDisplayText } from '../services/adminDataSupport.js';
import * as messages from '../services/messageRecordService.js';
import type { AdminDataServices } from './data.js';

const candidatesLimit = createRateLimitCheck({ bucket: 'models-token-candidates-read', max: 30, windowMs: 60_000 });

// 调试正文可以包含历史请求的头值和错误。明确的会话标识、粘滞键和提示由输出契约剔除。
function redactTrace<T extends object>(row: T): T {
  return Object.fromEntries(Object.entries(row).map(([key, value]) =>
    [key, typeof value === 'string' ? sanitizeDisplayText(value) : value])) as T;
}

function redactTraceRow<T extends { createdAt: string | null }>(row: T) {
  const trace = redactTrace(row);
  if (trace.createdAt === null) throw new TRPCError({ code: 'INTERNAL_SERVER_ERROR' });
  return { ...trace, createdAt: trace.createdAt };
}

export function createAdminDataServices(
  req: FastifyRequest, res: FastifyReply, clientIp: string, download: AdminDataServices['export'],
): AdminDataServices {
  return {
    async summary() {
      const { generatedAt, payload } = await getDashboardSummarySnapshot();
      return { generatedAt, ...payload };
    },
    async history() {
      const { payload } = await getDashboardInsightsSnapshot();
      return {
        siteAvailability: payload.siteAvailability.map(site => ({ ...site, siteName: sanitizeDisplayText(site.siteName) })),
        modelAnalysis: { callRanking: payload.modelAnalysis.callRanking.filter(row => !containsModelCredential(row.model)) },
      };
    },
    async sites({ days, refresh }) {
      // 快照还包含完整站点行，只交付统计，站点目录单独走站点接口。
      const { payload: { distribution, trend } } = await getSiteStatsSnapshot({ days, forceRefresh: refresh });
      return {
        distribution: distribution.map(site => ({
          ...site, siteName: sanitizeDisplayText(site.siteName), platform: sanitizeDisplayText(site.platform),
        })),
        trend: trend.map(({ date, sites }) => {
          const byName = new Map<string, typeof sites[string]>();
          for (const [name, row] of Object.entries(sites)) {
            const displayName = sanitizeDisplayText(name);
            const previous = byName.get(displayName);
            byName.set(displayName, previous ? {
              spend: toRoundedMicroNumber(previous.spend + row.spend),
              calls: previous.calls + row.calls,
            } : row);
          }
          return { date, sites: Object.fromEntries(byName) };
        }),
      };
    },
    counts: readResourceCounts,
    resources: readDashboardResourceSummary,
    routing: readRoutingInsights,
    page: queryUsageLogs,
    summarize: summarizeUsageLogs,
    detail: getInsightLogDetail,
    export: download,
    clients: listLogClients,
    async traces(input) {
      return { items: (await listProxyDebugTraces(input)).map(redactTraceRow) };
    },
    async trace(id) {
      const detail = await getProxyDebugTraceDetail(id);
      return detail && { trace: redactTraceRow(detail.trace), attempts: detail.attempts.map(redactTrace) };
    },
    async models(includePricing) {
      const models = (await getKnownModelsMarketplace(includePricing)).filter(model => !containsModelCredential(model.name));
      const counts = await tokenRouter.countModelProtocolChannels(models.map(model => model.name), getDownstreamRoutingPolicy(req));
      return { models: models.map(model => ({
        ...model, protocolCounts: counts[model.name], description: sanitizeDisplayText(model.description),
        supportedEndpointTypes: model.supportedEndpointTypes.map(type => sanitizeDisplayText(type)),
        tags: model.tags.map(tag => sanitizeDisplayText(tag)),
        pricingSources: model.pricingSources.map(source => ({
          ...source, siteName: sanitizeDisplayText(source.siteName), username: sanitizeDisplayText(source.username),
          ownerBy: sanitizeDisplayText(source.ownerBy), enableGroups: source.enableGroups.map(group => sanitizeDisplayText(group)),
          groupPricing: Object.fromEntries(Object.entries(source.groupPricing).map(([name, price]) => [sanitizeDisplayText(name), price])),
        })),
        accounts: model.accounts.map(account => ({
          ...account, site: sanitizeDisplayText(account.site), username: sanitizeDisplayText(account.username),
          platform: account.platform && sanitizeDisplayText(account.platform),
          status: account.status && sanitizeDisplayText(account.status),
          siteStatus: account.siteStatus && sanitizeDisplayText(account.siteStatus),
          oauthProvider: account.oauthProvider && sanitizeDisplayText(account.oauthProvider),
          tokens: account.tokens.map(token => ({ ...token, name: sanitizeDisplayText(token.name) })),
        })),
      })) };
    },
    candidates() {
      const limit = candidatesLimit(clientIp);
      if (!limit.allowed) {
        res.header('retry-after', String(limit.retryAfterSec));
        throw new TRPCError({ code: 'TOO_MANY_REQUESTS' });
      }
      limit.record();
      return readModelTokenCandidates();
    },
    refresh() {
      const { task, reused } = queueModelRefreshAndRouteRebuild();
      return { taskId: task.id, reused };
    },
    events: messages.listEvents,
    announcements: messages.listAnnouncements,
    announcement: messages.readAnnouncement,
    unread: messages.readUnreadCounts,
    read: messages.markRecordsRead,
    readAll: messages.markAllRecordsRead,
    clear: messages.clearRecords,
    sync(input) {
      const { siteId } = input;
      const { task, reused } = startBackgroundTask({
        type: 'site-announcements-sync',
        title: siteId ? `同步站点公告 #${siteId}` : '同步站点公告',
        dedupeKey: `site-announcements:${siteId ?? 'all'}`,
        notifyOnSuccess: false, notifyOnFailure: false,
        warningMessage: task => announcementSyncResultSchema.safeParse(task.result).data?.warning ?? '',
      }, () => messages.syncAnnouncements(input));
      return { taskId: task.id, reused };
    },
    search: queryGlobalSearch,
  };
}
