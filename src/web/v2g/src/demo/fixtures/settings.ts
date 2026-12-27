import { BALANCE_CNY_PER_USD } from '../../../../../shared/officialBalance.js';
import type { RuntimeSettingsView } from '../../../../domain/operationsContracts';

// 使用日志页的调试面板会一并读取运行设置；演示模式的设置接口返回同一份数据。
export const settings: RuntimeSettingsView = {
  workspaceName: '示例', checkinEnabled: false, defaultRoutePreset: 'balanced',
  proxyRequestTimeoutSec: 60, proxyMaxChannelAttempts: 3, proxyGlobalConcurrencyLimit: 0,
  notifyEnabled: false, notifyErrors: false, notifyBalance: false, notifyBalanceThresholdUsd: 0,
  checkinCron: '', checkinScheduleMode: 'interval', checkinIntervalHours: 24,
  balanceCnyPerUsd: BALANCE_CNY_PER_USD.default, balanceRefreshCron: '', logCleanupCron: '', logCleanupUsageLogsEnabled: false,
  logCleanupProgramLogsEnabled: false, logCleanupRetentionDays: 30,
  modelAvailabilityProbeEnabled: false, codexUpstreamWebsocketEnabled: false,
  protocolRoutingMode: 'default',
  responsesCompactFallbackToResponsesEnabled: false, disableCrossProtocolFallback: false,
  proxySessionChannelConcurrencyLimit: 0, proxySessionChannelQueueWaitMs: 0,
  proxyDebugTraceEnabled: false, proxyDebugCaptureHeaders: false,
  proxyDebugCaptureBodies: false, proxyDebugCaptureStreamChunks: false,
  proxyDebugTargetSessionId: '', proxyDebugTargetClientKind: '', proxyDebugTargetModel: '',
  proxyDebugRetentionHours: 24, proxyDebugMaxBodyBytes: 1024,
  routingFallbackUnitCost: 1, proxyFirstByteTimeoutSec: 30, tokenRouterFailureCooldownMaxSec: 0,
  routingWeights: { baseWeightFactor: 1, valueScoreFactor: 1, costWeight: 1, balanceWeight: 1, usageWeight: 1 },
  webhookUrl: '', barkUrl: '', webhookEnabled: false, barkEnabled: false,
  serverChanEnabled: false, serverChanKeyMasked: '', telegramEnabled: false,
  telegramApiBaseUrl: '', telegramBotTokenMasked: '', telegramChatId: '',
  telegramUseSystemProxy: false, telegramMessageThreadId: '', smtpEnabled: false,
  smtpHost: '', smtpPort: 0, smtpSecure: false, smtpUser: '', smtpPassMasked: '',
  smtpFrom: '', smtpTo: '', notifyCooldownSec: 0, adminIpAllowlist: [], currentAdminIp: '',
  serverTimeZone: 'UTC', systemProxyUrl: '', payloadRules: null, proxyErrorKeywords: [],
  proxyEmptyContentFailEnabled: false, proxyTokenMasked: '', globalBlockedBrands: [],
  globalAllowedModels: [], pendingFields: [], restartRequired: false,
};
