import { routingPresetSchema } from '../../shared/routeDefaults.js';
import { z } from 'zod';
import { BALANCE_CNY_PER_USD } from '../../shared/officialBalance.js';
import { protocolRoutingModes } from '../../shared/tokenRouteContract.js';
const str = z.string();
const num = z.number().finite();
const flag = z.boolean();
export const siteProbeDetailSchema = z.object({
  modelName: str, status: z.enum(['supported', 'unsupported', 'inconclusive', 'skipped']),
  latencyMs: num.nullable(), reason: str.optional(),
});
export type SiteProbeDetail = z.infer<typeof siteProbeDetailSchema>;
export const siteProbeResultSchema = z.object({
  success: flag, error: str.optional(), details: z.array(siteProbeDetailSchema),
  probed: num.int().nonnegative().optional(), unsupported: num.int().nonnegative().optional(),
});
export const keySummarySchema = z.object({
  success: z.literal(true),
  range: z.enum(['24h', '7d', 'all']),
  items: z.array(z.object({
    id: num,
    rangeUsage: z.object({
      totalRequests: num.int().nonnegative(), totalTokens: num, totalCost: num,
      unknownTokensRequests: num.int().nonnegative(), unknownCostRequests: num.int().nonnegative(),
      usageUnavailable: flag,
    }).refine((usage) => usage.unknownTokensRequests <= usage.totalRequests && usage.unknownCostRequests <= usage.totalRequests),
  })),
});
const runtimeSettingsFields = z.object({
  protocolRoutingMode: z.enum(protocolRoutingModes),
  workspaceName: str, checkinEnabled: flag, defaultRoutePreset: routingPresetSchema,
  proxyRequestTimeoutSec: num, proxyMaxChannelAttempts: num, proxyGlobalConcurrencyLimit: num,
  notifyEnabled: flag, notifyErrors: flag, notifyBalance: flag, notifyBalanceThresholdUsd: num,
  checkinCron: str, checkinScheduleMode: z.enum(['cron', 'interval']), checkinIntervalHours: num,
  balanceCnyPerUsd: num, balanceRefreshCron: str, logCleanupCron: str, logCleanupUsageLogsEnabled: flag, logCleanupProgramLogsEnabled: flag, logCleanupRetentionDays: num,
  modelAvailabilityProbeEnabled: flag, codexUpstreamWebsocketEnabled: flag, responsesCompactFallbackToResponsesEnabled: flag, disableCrossProtocolFallback: flag,
  proxySessionChannelConcurrencyLimit: num, proxySessionChannelQueueWaitMs: num,
  proxyDebugTraceEnabled: flag, proxyDebugCaptureHeaders: flag, proxyDebugCaptureBodies: flag, proxyDebugCaptureStreamChunks: flag,
  proxyDebugTargetSessionId: str, proxyDebugTargetClientKind: str, proxyDebugTargetModel: str, proxyDebugRetentionHours: num, proxyDebugMaxBodyBytes: num,
  routingFallbackUnitCost: num, proxyFirstByteTimeoutSec: num, tokenRouterFailureCooldownMaxSec: num,
  routingWeights: z.object({ baseWeightFactor: num, valueScoreFactor: num, costWeight: num, balanceWeight: num, usageWeight: num }),
  webhookUrl: str, barkUrl: str, webhookEnabled: flag, barkEnabled: flag, serverChanEnabled: flag, serverChanKeyMasked: str,
  telegramEnabled: flag, telegramApiBaseUrl: str, telegramBotTokenMasked: str, telegramChatId: str, telegramUseSystemProxy: flag, telegramMessageThreadId: str,
  smtpEnabled: flag, smtpHost: str, smtpPort: num, smtpSecure: flag, smtpUser: str, smtpPassMasked: str, smtpFrom: str, smtpTo: str, notifyCooldownSec: num,
  adminIpAllowlist: z.array(str), currentAdminIp: str, serverTimeZone: str, systemProxyUrl: str, payloadRules: z.record(str, z.unknown()).nullable(),
  proxyErrorKeywords: z.array(str), proxyEmptyContentFailEnabled: flag, proxyTokenMasked: str, globalBlockedBrands: z.array(str), globalAllowedModels: z.array(str),
  pendingFields: z.array(str).default([]), restartRequired: flag.default(false),
});
// 只在读取设置时补默认值。局部保存不能给未修改的字段补值。
export const runtimeSettingsSchema = runtimeSettingsFields.extend({
  protocolRoutingMode: runtimeSettingsFields.shape.protocolRoutingMode.default('default'),
  balanceCnyPerUsd: runtimeSettingsFields.shape.balanceCnyPerUsd.default(BALANCE_CNY_PER_USD.default),
});
export type RuntimeSettingsView = z.infer<typeof runtimeSettingsSchema>;
export const checkinItemSchema = z.object({ id: num, accountId: num.nullable(), accountName: str.nullable(), siteId: num.nullable(), siteName: str.nullable(), identityRevision: num.nullable(), status: str, message: str.nullable(), reward: str.nullable(), createdAt: str.nullable(), presetId: str.nullable(), rewardKind: str.nullable(), verificationState: str.nullable(), canRetry: flag });
export const checkinQuerySchema = z.object({ items: z.array(checkinItemSchema), total: num, limit: num, offset: num, summary: z.object({ success: num, failed: num, skipped: num }), retryAccountIds: z.array(num), retryLimitReached: flag.default(false) });
export const eventItemSchema = z.object({ id: num, type: str, relatedId: num.nullable(), relatedType: str.nullable(), title: str, message: str.nullable(), level: str.nullable(), read: flag.nullable(), createdAt: str.nullable() });
export const eventsQuerySchema = z.object({ items: z.array(eventItemSchema), total: num, globalUnread: num, limit: num, offset: num });
export const announcementItemSchema = z.object({ id: num, siteId: num, sourceKey: str.optional(), title: str, content: str, platform: str, level: str, sourceUrl: str.nullable(), upstreamCreatedAt: str.nullable(), firstSeenAt: str.nullable(), readAt: str.nullable(), endsAt: str.nullable() });
export const announcementsQuerySchema = z.object({ items: z.array(announcementItemSchema), total: num, globalUnread: num, limit: num, offset: num });
export type CheckinItem = z.infer<typeof checkinItemSchema>;
export type EventItem = z.infer<typeof eventItemSchema>;
export type AnnouncementItem = z.infer<typeof announcementItemSchema>;
export type RecordQuery = { limit?: number; offset?: number; q?: string; accountId?: number; siteId?: number; status?: string; level?: string; type?: string; read?: string; from?: string; to?: string };
export const webdavSchema = z.object({ success: flag, config: z.object({ enabled: flag, fileUrl: str, username: str, hasPassword: flag, passwordMasked: str, exportType: z.enum(['all', 'accounts', 'preferences']), autoSyncEnabled: flag, autoSyncCron: str }), state: z.object({ lastSyncAt: str.nullable(), lastError: str.nullable() }) });
export const importResultSchema = z.object({ success: flag, allImported: flag.optional(), outcome: z.enum(['complete', 'partial', 'failed']), message: str, committedSections: z.array(str), sectionResults: z.record(str, z.enum(['notRequested', 'committed', 'failed', 'notStarted'])), application: z.object({ state: z.enum(['applied', 'pending', 'failed']), pendingFields: z.array(str), appliedFields: z.array(str), restartRequired: flag }), warnings: z.array(str).optional(), summary: z.object({ importedSites: num, importedAccounts: num, importedProfiles: num, skippedAccounts: num, ignoredSections: z.array(str) }).optional() });
export type ImportResult = z.infer<typeof importResultSchema>;
export const notificationResultSchema = z.object({ success: flag, message: str, attempted: num, succeeded: num, failed: num, channels: z.array(z.object({ channel: str, attempted: flag, succeeded: flag, error: str.nullable() })) });
export const runtimeSettingsPatchSchema = runtimeSettingsFields.omit({ serverChanKeyMasked: true, telegramBotTokenMasked: true, smtpPassMasked: true, proxyTokenMasked: true, currentAdminIp: true, serverTimeZone: true, pendingFields: true, restartRequired: true }).partial().extend({ serverChanKey: str.optional(), telegramBotToken: str.optional(), smtpPass: str.optional(), proxyToken: str.optional(), clearSecrets: z.array(str).optional() });

/** 校验契约失败时抛出可读中文错误，避免把 Zod 默认英文 JSON 暴露到界面。 */
export function parseContract<T>(schema: z.ZodType<T>, value: unknown, message: string): T {
  const result = schema.safeParse(value);
  if (!result.success) throw new Error(message, { cause: result.error });
  return result.data;
}
