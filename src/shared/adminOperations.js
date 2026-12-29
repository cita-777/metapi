import { z } from 'zod';
import { parseReleaseVersion } from '../../scripts/runtime/update-contract.mjs';
import { BALANCE_CNY_PER_USD } from './officialBalance.js';
import { protocolRoutingModes } from './tokenRouteContract.js';

export const emptyCommandSchema = z.strictObject({});
export const adminRotationSchema = z.strictObject({
  oldToken: z.string().min(1),
  // 令牌还要能放进 Authorization 和监控会话的 Cookie。
  newToken: z.string().min(6).regex(/^[\x21-\x7e]+$/).refine((token) => !/[;,"\\]/.test(token)),
}).refine(({ oldToken, newToken }) => oldToken !== newToken);

export const monitorSettingsSchema = z.strictObject({ ldohCookie: z.string().nullable() });
export const notificationTestSchema = z.strictObject({
  channel: z.enum(['webhook', 'bark', 'serverchan', 'telegram', 'smtp']).optional(),
});
export const proxyTestSettingsSchema = z.strictObject({ proxyUrl: z.string().optional() });

const text = z.string();
const flag = z.boolean();
const list = z.union([z.array(text), text]);
const nonnegative = z.number().nonnegative();
const secret = z.enum(['serverChanKey', 'telegramBotToken', 'smtpPass']);
// 此处限定传输字段及类型。Cron、IP 白名单、设置组合和旧备份的兼容规则由服务端设置注册表统一处理。
export const runtimeSettingsPatchSchema = z.strictObject({
  workspaceName: text.trim().min(1).max(80),
  checkinEnabled: flag, checkinScheduleMode: z.enum(['cron', 'interval']),
  checkinCron: text, checkinIntervalHours: z.int().min(1).max(24),
  balanceRefreshCron: text,
  balanceCnyPerUsd: z.number().min(BALANCE_CNY_PER_USD.min).max(BALANCE_CNY_PER_USD.max),
  defaultRoutePreset: z.enum(['balanced', 'stable', 'cost']),
  systemProxyUrl: text, proxyToken: z.union([z.literal(''), text.trim().startsWith('sk-').min(6)]),
  adminIpAllowlist: list, clearSecrets: z.array(secret),
  payloadRules: z.record(text, z.unknown()).nullable(),
  modelAvailabilityProbeEnabled: flag, codexUpstreamWebsocketEnabled: flag,
  responsesCompactFallbackToResponsesEnabled: flag, protocolRoutingMode: z.enum(protocolRoutingModes),
  disableCrossProtocolFallback: flag, proxyEmptyContentFailEnabled: flag,
  proxyRequestTimeoutSec: z.union([z.literal(0), z.int().min(5).max(600)]),
  proxyMaxChannelAttempts: z.int().positive(), proxyGlobalConcurrencyLimit: z.int().min(0).max(1000),
  proxyFirstByteTimeoutSec: nonnegative, proxySessionChannelConcurrencyLimit: nonnegative,
  proxySessionChannelQueueWaitMs: nonnegative, proxyDebugTraceEnabled: flag,
  proxyDebugCaptureHeaders: flag, proxyDebugCaptureBodies: flag, proxyDebugCaptureStreamChunks: flag,
  proxyDebugTargetSessionId: text, proxyDebugTargetClientKind: text, proxyDebugTargetModel: text,
  proxyDebugRetentionHours: z.number().min(1), proxyDebugMaxBodyBytes: z.number().min(1024),
  logCleanupCron: text, logCleanupUsageLogsEnabled: flag, logCleanupProgramLogsEnabled: flag,
  logCleanupRetentionDays: z.number().min(1),
  notifyEnabled: flag, notifyBalance: flag, notifyErrors: flag, notifyBalanceThresholdUsd: nonnegative,
  notifyCooldownSec: nonnegative, webhookUrl: text, webhookEnabled: flag, barkUrl: text, barkEnabled: flag,
  serverChanEnabled: flag, serverChanKey: text, telegramEnabled: flag, telegramApiBaseUrl: text,
  telegramBotToken: text, telegramChatId: text, telegramUseSystemProxy: flag, telegramMessageThreadId: text,
  smtpEnabled: flag, smtpHost: text, smtpPort: z.number().min(1).max(65535), smtpSecure: flag,
  smtpUser: text, smtpPass: text, smtpFrom: text, smtpTo: text,
  routingFallbackUnitCost: z.number().positive(), tokenRouterFailureCooldownMaxSec: z.number().positive(),
  routingWeights: z.strictObject({
    baseWeightFactor: nonnegative, valueScoreFactor: nonnegative, costWeight: nonnegative,
    balanceWeight: nonnegative, usageWeight: nonnegative,
  }).partial(),
  proxyErrorKeywords: list, globalBlockedBrands: list, globalAllowedModels: list,
}).partial().refine((patch) =>
  Object.keys(patch).length > 0 && !patch.clearSecrets?.some((key) => patch[key]));

export const databaseTargetSchema = z.strictObject({
  dialect: z.enum(['sqlite', 'mysql', 'postgres']),
  connectionString: text.trim().min(1),
  ssl: flag.optional(),
});
export const databaseMigrationSchema = databaseTargetSchema.extend({ overwrite: flag.default(false) });
export const maintenanceCommandSchema = z.strictObject({
  action: z.enum(['clear-cache', 'clear-usage', 'factory-reset']), confirmed: z.literal(true),
});

const backupType = z.enum(['all', 'accounts', 'preferences']);
export const backupExportSchema = z.strictObject({ type: backupType.optional() });
// 文件格式有多个版本。仅对导入命令做严格字段检查，文件交给已有的分段校验和引用检查。
export const backupImportSchema = z.strictObject({
  data: z.record(text, z.unknown()).refine((data) => data.timestamp != null && data.version !== 1),
});
export const webdavTransferSchema = z.strictObject({ fileUrl: text.min(1), username: text, exportType: backupType });
export const backupWebdavSchema = z.strictObject({
  enabled: flag, fileUrl: text, username: text, password: text, clearPassword: flag,
  exportType: backupType, autoSyncEnabled: flag, autoSyncCron: text,
}).partial().refine((input) => !(input.clearPassword && input.password));

export const updateConfigSchema = z.strictObject({
  enabled: flag.optional(), autoCheck: flag.optional(), channel: z.enum(['stable', 'development']).optional(),
});
export const updateCommandSchema = z.strictObject({
  action: z.enum(['deploy', 'rollback']),
  targetVersion: text.trim().refine((value) => !!parseReleaseVersion(value)).optional(),
});
