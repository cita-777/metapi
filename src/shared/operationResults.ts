import { z } from 'zod';
import { backgroundTaskWatchSchema } from './backgroundTaskEvents.js';
import { routingPresetSchema } from './routeDefaults.js';
import { BALANCE_CNY_PER_USD } from './officialBalance.js';
import { protocolRoutingModes } from './tokenRouteContract.js';
const str = z.string();
const num = z.number().finite();
const flag = z.boolean();
const count = z.int().nonnegative();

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

const exportType = z.enum(['all', 'accounts', 'preferences']);
export const webdavSchema = z.object({
  success: flag,
  config: z.object({
    enabled: flag, fileUrl: str, username: str, hasPassword: flag, passwordMasked: str,
    exportType, autoSyncEnabled: flag, autoSyncCron: str,
  }),
  state: z.object({ lastSyncAt: str.nullable(), lastError: str.nullable(), schedulePending: flag }),
});

export const notificationResultSchema = z.object({
  success: flag, message: str, attempted: count, succeeded: count, failed: count,
  channels: z.array(z.object({ channel: str, attempted: flag, succeeded: flag, error: str.nullable() })),
}).refine(({ success, attempted, succeeded, failed, channels }) =>
  success === (attempted > 0 && failed === 0)
  && attempted === channels.filter(item => item.attempted).length
  && succeeded === channels.filter(item => item.succeeded).length
  && failed === channels.length - succeeded
  && channels.every(item => !item.succeeded || (item.attempted && item.error === null)));

export const credentialSchema = z.object({ masked: str.min(1) });
export const rotatedSchema = z.strictObject({ success: z.literal(true), session: z.literal('refresh') });
export const workspaceSchema = z.object({ workspaceName: str });
const application = z.object({
  state: z.enum(['applied', 'pending', 'failed']), pendingFields: z.array(str),
  appliedFields: z.array(str), restartRequired: flag,
}).refine(({ state, pendingFields, restartRequired }) =>
  state !== 'applied' || (!pendingFields.length && !restartRequired));
export const settingsSavedSchema = z.object({
  success: flag, message: str, persistedFields: z.array(str), application,
}).refine((v) => v.success === (v.application.state === 'applied'));
export const settingsAppliedSchema = z.object({
  success: flag, message: str, pendingFields: z.array(str), restartRequired: flag,
}).refine((v) => v.success === (v.pendingFields.length === 0));
export const proxyProbeSchema = z.object({
  reachable: z.literal(true), ok: flag, statusCode: z.int().min(100).max(599), latencyMs: num.nonnegative(),
});
export const acceptedTaskSchema = z.strictObject({ taskId: backgroundTaskWatchSchema.shape.taskId, reused: flag });
export const maintenanceResultSchema = z.discriminatedUnion('action', [
  z.strictObject({
    action: z.literal('clear-cache'), deletedModelAvailability: count, deletedRouteChannels: count,
    deletedTokenRoutes: count, rebuild: acceptedTaskSchema.nullable(),
  }),
  z.strictObject({ action: z.literal('clear-usage'), deletedProxyLogs: count }),
  z.strictObject({ action: z.literal('factory-reset') }),
]);

const dialect = z.enum(['sqlite', 'mysql', 'postgres']);
export const databaseTargetViewSchema = z.object({ dialect, connection: str, ssl: flag });
export const databaseStateSchema = z.object({
  active: databaseTargetViewSchema, saved: databaseTargetViewSchema.nullable(), restartRequired: flag,
});
export const migrationResultSchema = z.object({
  dialect, connection: str, overwrite: flag, version: str, timestamp: num,
  rows: z.object({
    sites: count, accounts: count, accountTokens: count, tokenRoutes: count, routeChannels: count, settings: count,
  }).catchall(count),
});

// 备份包含版本相关的扩展列，必须原样交还给已通过认证的下载者。普通操作回执只保留可展示字段。
const accounts = z.looseObject({ sites: z.array(z.unknown()), accounts: z.array(z.unknown()) });
const preferences = z.looseObject({ settings: z.array(z.unknown()) });
const file = z.object({ timestamp: num, version: str });
export const backupFileSchema = z.union([
  file.extend({ accounts, preferences }),
  file.extend({ type: z.literal('accounts'), accounts }),
  file.extend({ type: z.literal('preferences'), preferences }),
]);
const section = z.enum(['accounts', 'preferences']);
const sectionStatus = z.enum(['notRequested', 'committed', 'failed', 'notStarted']);
const importWarning = z.enum(['recreateOauthRouteUnits', 'webdavSyncTimeNotSaved', 'reviewSkippedEntries']);
export type ImportWarning = z.output<typeof importWarning>;
export const importResultSchema = z.object({
  outcome: z.enum(['complete', 'partial', 'failed']), allImported: flag, message: str,
  committedSections: z.array(section), sectionResults: z.object({ accounts: sectionStatus, preferences: sectionStatus }),
  application, routeRefresh: acceptedTaskSchema.nullish(), warningCount: count,
  warningCodes: z.array(importWarning).optional(),
  summary: z.object({
    importedSites: count, importedAccounts: count, importedProfiles: count, importedApiKeyConnections: count,
    skippedAccounts: count, ignoredSections: z.array(str),
  }).optional(),
}).refine(({ committedSections, sectionResults, allImported, application, outcome, routeRefresh }) => {
  // 回执决定能否再次提交，整体结论必须与每段实际写入及运行状态一致。
  const requested = section.options.filter(name => sectionResults[name] !== 'notRequested');
  const committed = requested.filter(name => sectionResults[name] === 'committed');
  if (!requested.length || committed.length !== committedSections.length
    || !committed.every(name => committedSections.includes(name))) return false;
  if (routeRefresh && sectionResults.accounts !== 'committed') return false;
  if (allImported !== (committed.length === requested.length)) return false;
  if (!committed.length) return outcome === 'failed';
  return outcome === (allImported && application.state === 'applied' ? 'complete' : 'partial');
});
export type ImportResult = z.output<typeof importResultSchema>;
export const webdavExportResultSchema = z.object({
  exportType, syncedAt: z.iso.datetime(), stateSaved: flag,
});
export const monitorConfigSchema = z.object({ ldohCookieConfigured: flag, ldohCookieMasked: str });
export const monitorSessionSchema = z.object({ expiresAt: z.iso.datetime() });

const channel = z.enum(['stable', 'development']);
export const updatePreferencesSchema = z.object({ enabled: flag, channel, autoCheck: flag });
const release = z.object({
  channel: channel.optional(), prerelease: flag.optional(), source: z.literal('github-release'),
  rawVersion: str, normalizedVersion: str, tagName: str, displayVersion: str, url: str.nullable(),
  publishedAt: str.nullable(), assets: z.array(z.object({
    name: str, downloadUrl: str, size: num.nullable(), contentType: str.nullable(),
  })),
});
const taskInfo = z.object({ id: str.min(1), status: str });
export const updateStatusSchema = z.object({
  currentChannel: channel.nullish(), updateAction: z.enum(['upgrade', 'switch']).nullish(),
  updateBlockedReason: str.nullish(), supported: flag, mode: str, reason: str.nullable(),
  currentVersion: str, latestRelease: release.nullable(),
  installedVersions: z.array(z.object({ version: str, current: flag, previous: flag, switchBlockedReason: str.nullish() })),
  updateState: z.enum(['idle', 'checking', 'downloading', 'staging', 'switching', 'restarting', 'healthy', 'failed', 'rolled_back', 'unsupported']),
  restartPending: flag, canUpdate: flag, canRollback: flag, lastError: str.nullable(), config: updatePreferencesSchema,
  runningTask: taskInfo.extend({ logs: z.array(z.object({ message: str })).optional() }).nullish(),
  lastFinishedTask: taskInfo.extend({ finishedAt: str.nullish(), error: str.nullish() }).nullish(),
  runtime: z.object({ taskId: str.nullish() }).nullish(),
});
