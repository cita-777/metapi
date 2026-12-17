import { FastifyInstance } from 'fastify';
import cron from 'node-cron';
import { config, normalizeTokenRouterFailureCooldownMaxSec } from '../../config.js';
import { db, schema } from '../../db/index.js';
import { eq } from 'drizzle-orm';
import { upsertSetting } from '../../db/upsertSetting.js';
import { isTunnelAdminRequest } from '../../tunnelAccessPolicy.js';
import { normalizeRouteRoutingStrategy } from '../../services/routeRoutingStrategy.js';
import { updateBalanceRefreshCron, updateCheckinSchedule, updateLogCleanupSettings } from '../../services/checkinScheduler.js';
import { sendNotification } from '../../services/notifyService.js';
import {
  parseRuntimeSettingsPayload,
} from '../../contracts/settingsRoutePayloads.js';
import { getResolvedTimeZone } from '../../services/localTimeService.js';
import { findInvalidIpAllowlistEntries, getTrustedClientIp, isIpAllowed } from '../../middleware/clientIp.js';
import { normalizeLogCleanupRetentionDays } from '../../shared/logCleanupRetentionDays.js';
import { stopProxyLogRetentionService } from '../../services/proxyLogRetentionService.js';
import { parsePayloadRulesConfigInput } from '../../services/payloadRules.js';
import { normalizeRedactionSettings } from '../../services/redactionSettings.js';
import type { RedactionSettings } from '../../shared/redaction/index.js';
import { appendSettingsEvent } from './settingsShared.js';
import { registerSettingsMaintenanceRoutes } from './settingsMaintenance.js';
import { registerSettingsDatabaseRoutes } from './settingsDatabase.js';
import { registerSettingsBackupRoutes } from './settingsBackup.js';
import { registerSettingsRedactionRoutes } from './settingsRedaction.js';

type RoutingWeights = typeof config.routingWeights;

interface RuntimeSettingsBody {
  payloadRules?: unknown;
  redaction?: unknown;
  sensitiveWordDetectionEnabled?: boolean;
  antiProbeMinTextLength?: number;
  codexUpstreamWebsocketEnabled?: boolean;
  streamIncludeUsageEnabled?: boolean;
  contextAwareRouting?: 'off' | 'exclude_known' | 'strict';
  contextRoutingMarginPct?: number;
  contextRoutingDefaultOutputTokens?: number;
  responsesCompactFallbackToResponsesEnabled?: boolean;
  disableCrossProtocolFallback?: boolean;
  proxySessionChannelConcurrencyLimit?: number;
  proxySessionChannelQueueWaitMs?: number;
  proxyDebugTraceEnabled?: boolean;
  proxyDebugCaptureHeaders?: boolean;
  proxyDebugCaptureBodies?: boolean;
  proxyDebugCaptureStreamChunks?: boolean;
  proxyDebugTargetSessionId?: string;
  proxyDebugTargetClientKind?: string;
  proxyDebugTargetModel?: string;
  proxyDebugRetentionHours?: number;
  proxyDebugMaxBodyBytes?: number;
  checkinCron?: string;
  checkinScheduleMode?: 'cron' | 'interval';
  checkinIntervalHours?: number;
  turnstileSolverEnabled?: boolean;
  turnstileSolverBaseUrl?: string;
  turnstileSolverApiKey?: string;
  turnstileSolverTimeoutSeconds?: number;
  balanceRefreshCron?: string;
  logCleanupCron?: string;
  logCleanupUsageLogsEnabled?: boolean;
  logCleanupProgramLogsEnabled?: boolean;
  logCleanupRetentionDays?: number;
  webhookUrl?: string;
  webhookSecret?: string;
  webhookEnabled?: boolean;
  notifyChannels?: Array<{ id: string; url: string; secret?: string; enabled?: boolean; label?: string; kind?: 'dingtalk' | 'feishu' | 'wecom' | 'custom' }>;
  serverChanEnabled?: boolean;
  serverChanKey?: string;
  telegramEnabled?: boolean;
  telegramApiBaseUrl?: string;
  telegramBotToken?: string;
  telegramChatId?: string;
  telegramMessageThreadId?: string;
  smtpEnabled?: boolean;
  smtpHost?: string;
  smtpPort?: number;
  smtpSecure?: boolean;
  smtpUser?: string;
  smtpPass?: string;
  smtpFrom?: string;
  smtpTo?: string;
  notifyCooldownSec?: number;
  adminIpAllowlist?: string[] | string;
  tunnelDashboardAccess?: boolean;
  routingFallbackUnitCost?: number;
  proxyFirstByteTimeoutSec?: number;
  proxyFirstByteWindowFloorSec?: number;
  proxyRouteProbeRate?: number;
  proxyConcurrencySpreadEnabled?: boolean;
  tokenRouterFailureCooldownMaxSec?: number;
  routeProbabilityFloor?: number;
  routeQuotaExhaustionExclude?: boolean;
  routingWeights?: Partial<RoutingWeights>;
  defaultRoutingStrategy?: string;
  proxyErrorKeywords?: string[] | string;
  proxyEmptyContentFailEnabled?: boolean;
}

function maskSecret(value: string): string {
  if (!value) return '';
  if (value.length <= 8) return '****';
  return `${value.slice(0, 4)}****${value.slice(-4)}`;
}

/**
 * Read the Turnstile solver config from the settings table.
 * Absent/unparseable config falls back to "disabled with empty fields",
 * which keeps historical behavior: without a config, checkin flows run
 * exactly as before this feature existed.
 */
const TURNSTILE_SOLVER_CONFIG_KEY = 'turnstile_solver_config';
async function readTurnstileSolverConfig(): Promise<{ enabled: boolean; baseUrl: string; apiKey: string; timeoutSeconds: number }> {
  try {
    const row = await db.select({ value: schema.settings.value })
      .from(schema.settings)
      .where(eq(schema.settings.key, TURNSTILE_SOLVER_CONFIG_KEY))
      .get();
    if (!row?.value) {
      return { enabled: false, baseUrl: '', apiKey: '', timeoutSeconds: 60 };
    }
    const parsed: unknown = JSON.parse(String(row.value));
    if (!parsed || typeof parsed !== 'object') {
      return { enabled: false, baseUrl: '', apiKey: '', timeoutSeconds: 60 };
    }
    const p = parsed as Record<string, unknown>;
    return {
      enabled: p.enabled !== false,
      baseUrl: String(p.baseUrl || '').trim(),
      apiKey: String(p.apiKey || '').trim(),
      timeoutSeconds: Math.min(180, Math.max(15, Number(p.timeoutSeconds) || 60)),
    };
  } catch {
    return { enabled: false, baseUrl: '', apiKey: '', timeoutSeconds: 60 };
  }
}

function toPositiveNumberOrFallback(value: unknown, fallback: number) {
  const n = Number(value);
  if (!Number.isFinite(n) || n < 0) return fallback;
  return n;
}

function toStringList(value: unknown): string[] {
  if (Array.isArray(value)) {
    return value
      .map((item) => (typeof item === 'string' ? item.trim() : ''))
      .filter((item) => item.length > 0);
  }
  if (typeof value === 'string') {
    return value
      .split(',')
      .map((item) => item.trim())
      .filter((item) => item.length > 0);
  }
  return [];
}

function parseProxyErrorKeywords(value: unknown): string[] {
  const splitKeywords = (input: string): string[] => input
    .split(/\r?\n|,/)
    .map((item) => item.trim())
    .filter((item) => item.length > 0);

  if (Array.isArray(value)) {
    const keywords = value.flatMap((item) => {
      if (typeof item !== 'string') return [];
      return splitKeywords(item);
    });
    return keywords;
  }

  if (typeof value === 'string') {
    const keywords = splitKeywords(value);
    return keywords;
  }

  throw new Error('上游错误关键词格式无效：需要 string 或 string[]');
}

function parseBooleanFlag(value: unknown, label: string): boolean {
  if (typeof value === 'boolean') return value;
  throw new Error(`${label}格式无效：需要 boolean`);
}

function isValidHttpUrl(raw: string): boolean {
  const value = String(raw || '').trim();
  if (!value) return false;
  try {
    const parsed = new URL(value);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

function normalizeTelegramApiBaseUrl(raw: string): string {
  return String(raw || '').trim().replace(/\/+$/, '');
}

function normalizeTelegramMessageThreadId(raw: unknown): string {
  return String(raw || '').trim();
}

function isValidTelegramMessageThreadId(raw: string): boolean {
  return /^[1-9]\d*$/.test(raw);
}

function applyImportedSettingToRuntime(key: string, value: unknown) {
  switch (key) {
    case 'checkin_cron': {
      if (typeof value !== 'string' || !value || !cron.validate(value)) return;
      config.checkinCron = value;
      updateCheckinSchedule({
        mode: config.checkinScheduleMode,
        cronExpr: config.checkinCron,
        intervalHours: config.checkinIntervalHours,
      });
      return;
    }
    case 'checkin_schedule_mode': {
      if (value !== 'cron' && value !== 'interval') return;
      const nextMode: 'cron' | 'interval' = value;
      config.checkinScheduleMode = nextMode;
      updateCheckinSchedule({
        mode: config.checkinScheduleMode,
        cronExpr: config.checkinCron,
        intervalHours: config.checkinIntervalHours,
      });
      return;
    }
    case 'checkin_interval_hours': {
      const intervalHours = Number(value);
      if (!Number.isFinite(intervalHours) || intervalHours < 1 || intervalHours > 24) return;
      config.checkinIntervalHours = Math.trunc(intervalHours);
      updateCheckinSchedule({
        mode: config.checkinScheduleMode,
        cronExpr: config.checkinCron,
        intervalHours: config.checkinIntervalHours,
      });
      return;
    }
    case 'balance_refresh_cron': {
      if (typeof value !== 'string' || !value || !cron.validate(value)) return;
      config.balanceRefreshCron = value;
      updateBalanceRefreshCron(value);
      return;
    }
    case 'log_cleanup_cron': {
      if (typeof value !== 'string' || !value || !cron.validate(value)) return;
      config.logCleanupConfigured = true;
      updateLogCleanupSettings({ cronExpr: value });
      stopProxyLogRetentionService();
      return;
    }
    case 'log_cleanup_usage_logs_enabled': {
      if (typeof value !== 'boolean') return;
      config.logCleanupConfigured = true;
      updateLogCleanupSettings({ usageLogsEnabled: value });
      stopProxyLogRetentionService();
      return;
    }
    case 'log_cleanup_program_logs_enabled': {
      if (typeof value !== 'boolean') return;
      config.logCleanupConfigured = true;
      updateLogCleanupSettings({ programLogsEnabled: value });
      stopProxyLogRetentionService();
      return;
    }
    case 'log_cleanup_retention_days': {
      const retentionDays = Number(value);
      if (!Number.isFinite(retentionDays) || retentionDays < 1) return;
      config.logCleanupConfigured = true;
      updateLogCleanupSettings({ retentionDays: Math.trunc(retentionDays) });
      stopProxyLogRetentionService();
      return;
    }
    case 'codex_upstream_websocket_enabled': {
      if (typeof value !== 'boolean') return;
      config.codexUpstreamWebsocketEnabled = value;
      return;
    }
    case 'stream_include_usage_enabled': {
      if (typeof value !== 'boolean') return;
      config.streamIncludeUsageEnabled = value;
      return;
    }
    case 'context_aware_routing': {
      if (value !== 'off' && value !== 'exclude_known' && value !== 'strict') return;
      config.contextAwareRouting = value;
      return;
    }
    case 'context_routing_margin_pct': {
      const marginPct = Number(value);
      if (!Number.isFinite(marginPct) || marginPct < 0) return;
      config.contextRoutingMarginPct = Math.min(50, marginPct);
      return;
    }
    case 'context_routing_default_output_tokens': {
      const defaultOutputTokens = Number(value);
      if (!Number.isFinite(defaultOutputTokens) || defaultOutputTokens < 0) return;
      config.contextRoutingDefaultOutputTokens = Math.trunc(defaultOutputTokens);
      return;
    }
    case 'responses_compact_fallback_to_responses_enabled': {
      if (typeof value !== 'boolean') return;
      config.responsesCompactFallbackToResponsesEnabled = value;
      return;
    }
    case 'disable_cross_protocol_fallback': {
      if (typeof value !== 'boolean') return;
      config.disableCrossProtocolFallback = value;
      return;
    }
    case 'proxy_error_keywords': {
      try {
        config.proxyErrorKeywords = parseProxyErrorKeywords(value);
      } catch {
        return;
      }
      return;
    }
    case 'proxy_session_channel_concurrency_limit': {
      const limit = Number(value);
      if (!Number.isFinite(limit) || limit < 0) return;
      config.proxySessionChannelConcurrencyLimit = Math.trunc(limit);
      return;
    }
    case 'proxy_session_channel_queue_wait_ms': {
      const queueWaitMs = Number(value);
      if (!Number.isFinite(queueWaitMs) || queueWaitMs < 0) return;
      config.proxySessionChannelQueueWaitMs = Math.trunc(queueWaitMs);
      return;
    }
    case 'proxy_debug_trace_enabled': {
      try {
        config.proxyDebugTraceEnabled = parseBooleanFlag(value, '代理调试追踪开关');
      } catch {
        return;
      }
      return;
    }
    case 'proxy_debug_capture_headers': {
      try {
        config.proxyDebugCaptureHeaders = parseBooleanFlag(value, '代理调试请求头采集');
      } catch {
        return;
      }
      return;
    }
    case 'proxy_debug_capture_bodies': {
      try {
        config.proxyDebugCaptureBodies = parseBooleanFlag(value, '代理调试请求体采集');
      } catch {
        return;
      }
      return;
    }
    case 'proxy_debug_capture_stream_chunks': {
      try {
        config.proxyDebugCaptureStreamChunks = parseBooleanFlag(value, '代理调试流式分片采集');
      } catch {
        return;
      }
      return;
    }
    case 'proxy_debug_target_session_id': {
      config.proxyDebugTargetSessionId = typeof value === 'string' ? value.trim() : '';
      return;
    }
    case 'proxy_debug_target_client_kind': {
      config.proxyDebugTargetClientKind = typeof value === 'string' ? value.trim() : '';
      return;
    }
    case 'proxy_debug_target_model': {
      config.proxyDebugTargetModel = typeof value === 'string' ? value.trim() : '';
      return;
    }
    case 'proxy_debug_retention_hours': {
      const retentionHours = Number(value);
      if (!Number.isFinite(retentionHours) || retentionHours < 1) return;
      config.proxyDebugRetentionHours = Math.trunc(retentionHours);
      return;
    }
    case 'proxy_debug_max_body_bytes': {
      const maxBodyBytes = Number(value);
      if (!Number.isFinite(maxBodyBytes) || maxBodyBytes < 1024) return;
      config.proxyDebugMaxBodyBytes = Math.trunc(maxBodyBytes);
      return;
    }
    case 'proxy_empty_content_fail_enabled': {
      try {
        config.proxyEmptyContentFailEnabled = parseBooleanFlag(value, '空内容判定失败开关');
      } catch {
        return;
      }
      return;
    }
    case 'webhook_secret': {
      if (typeof value !== 'string') return;
      config.webhookSecret = value.trim();
      return;
    }
    case 'webhook_url': {
      if (typeof value !== 'string') return;
      config.webhookUrl = value.trim();
      return;
    }
    case 'webhook_enabled': {
      config.webhookEnabled = !!value;
      return;
    }
    case 'notify_channels': {
      let candidate: unknown = value;
      if (typeof value === 'string') {
        try { candidate = JSON.parse(value) as unknown; } catch { return; }
      }
      if (Array.isArray(candidate)) {
        config.notifyChannels = candidate.filter(
          (c): c is { id: string; url: string; secret: string; enabled: boolean; label?: string; kind?: 'dingtalk' | 'feishu' | 'wecom' | 'custom' } =>
            typeof c === 'object' && c !== null
            && typeof (c as { id?: unknown }).id === 'string'
            && typeof (c as { url?: unknown }).url === 'string',
        );
      }
      return;
    }
    case 'serverchan_enabled': {
      config.serverChanEnabled = !!value;
      return;
    }
    case 'serverchan_key': {
      if (typeof value !== 'string') return;
      config.serverChanKey = value.trim();
      return;
    }
    case 'telegram_enabled': {
      config.telegramEnabled = !!value;
      return;
    }
    case 'telegram_api_base_url': {
      if (typeof value !== 'string') return;
      config.telegramApiBaseUrl = normalizeTelegramApiBaseUrl(value) || 'https://api.telegram.org';
      return;
    }
    case 'telegram_bot_token': {
      if (typeof value !== 'string') return;
      config.telegramBotToken = value.trim();
      return;
    }
    case 'telegram_chat_id': {
      if (typeof value !== 'string') return;
      config.telegramChatId = value.trim();
      return;
    }
    case 'telegram_message_thread_id': {
      if (typeof value !== 'string') return;
      config.telegramMessageThreadId = value.trim();
      return;
    }
    case 'smtp_enabled': {
      config.smtpEnabled = !!value;
      return;
    }
    case 'smtp_host': {
      if (typeof value !== 'string') return;
      config.smtpHost = value.trim();
      return;
    }
    case 'smtp_port': {
      const n = Number(value);
      if (!Number.isFinite(n) || n <= 0) return;
      config.smtpPort = Math.trunc(n);
      return;
    }
    case 'smtp_secure': {
      config.smtpSecure = !!value;
      return;
    }
    case 'smtp_user': {
      if (typeof value !== 'string') return;
      config.smtpUser = value.trim();
      return;
    }
    case 'smtp_pass': {
      if (typeof value !== 'string') return;
      config.smtpPass = value.trim();
      return;
    }
    case 'smtp_from': {
      if (typeof value !== 'string') return;
      config.smtpFrom = value.trim();
      return;
    }
    case 'smtp_to': {
      if (typeof value !== 'string') return;
      config.smtpTo = value.trim();
      return;
    }
    case 'notify_cooldown_sec': {
      const n = Number(value);
      if (!Number.isFinite(n) || n < 0) return;
      config.notifyCooldownSec = Math.trunc(n);
      return;
    }
    case 'admin_ip_allowlist': {
      config.adminIpAllowlist = toStringList(value);
      return;
    }
    case 'routing_weights': {
      if (!value || typeof value !== 'object') return;
      const rw = value as Partial<RoutingWeights>;
      config.routingWeights = {
        baseWeightFactor: toPositiveNumberOrFallback(rw.baseWeightFactor, config.routingWeights.baseWeightFactor),
        valueScoreFactor: toPositiveNumberOrFallback(rw.valueScoreFactor, config.routingWeights.valueScoreFactor),
        costWeight: toPositiveNumberOrFallback(rw.costWeight, config.routingWeights.costWeight),
        balanceWeight: toPositiveNumberOrFallback(rw.balanceWeight, config.routingWeights.balanceWeight),
        usageWeight: toPositiveNumberOrFallback(rw.usageWeight, config.routingWeights.usageWeight),
      };
      return;
    }
    case 'default_routing_strategy': {
      config.defaultRoutingStrategy = normalizeRouteRoutingStrategy(value);
      return;
    }
    case 'routing_fallback_unit_cost': {
      const n = Number(value);
      if (!Number.isFinite(n) || n <= 0) return;
      config.routingFallbackUnitCost = Math.max(1e-6, n);
      return;
    }
    case 'proxy_first_byte_timeout_sec': {
      const n = Number(value);
      if (!Number.isFinite(n) || n < 0) return;
      config.proxyFirstByteTimeoutSec = Math.max(0, Math.trunc(n));
      return;
    }
    case 'proxy_first_byte_window_floor_sec': {
      const n = Number(value);
      if (!Number.isFinite(n) || n < 0) return;
      config.proxyFirstByteWindowFloorSec = Math.max(0, Math.trunc(n));
      return;
    }
    case 'proxy_route_probe_rate': {
      const n = Number(value);
      if (!Number.isFinite(n) || n < 0 || n > 1) return;
      config.proxyRouteProbeRate = Math.min(1, Math.max(0, n));
      return;
    }
    case 'proxy_concurrency_spread_enabled': {
      if (typeof value === 'boolean') {
        config.proxyConcurrencySpreadEnabled = value;
        return;
      }
      const normalized = typeof value === 'string' ? value.trim().toLowerCase() : '';
      if (normalized === 'true' || normalized === 'false') {
        config.proxyConcurrencySpreadEnabled = normalized === 'true';
      }
      return;
    }
    case 'token_router_failure_cooldown_max_sec': {
      const normalized = normalizeTokenRouterFailureCooldownMaxSec(value);
      if (normalized == null) return;
      config.tokenRouterFailureCooldownMaxSec = normalized;
      return;
    }
    case 'post_refresh_probe_enabled':
    case 'post_refresh_probe_model':
    case 'post_refresh_probe_scope':
      return;
    default:
      return;
  }
}

async function getRuntimeSettingsResponse(currentAdminIp = '', tunnelClientView = false) {
  const { resolveGlobalSensitiveWordDetection, resolveAntiProbeMinTextLength } = await import('../../services/sensitiveWordDetectionService.js');
  const sensitiveWordDetectionEnabled = await resolveGlobalSensitiveWordDetection();
  const antiProbeMinTextLength = await resolveAntiProbeMinTextLength();
  const turnstileSolverConfig = await readTurnstileSolverConfig();
  return {
    checkinCron: config.checkinCron,
    checkinScheduleMode: config.checkinScheduleMode,
    checkinIntervalHours: config.checkinIntervalHours,
    // Turnstile 过盾求解器：enabled + masked key（不回显明文 apiKey）
    turnstileSolverEnabled: turnstileSolverConfig.enabled,
    turnstileSolverBaseUrl: turnstileSolverConfig.baseUrl,
    turnstileSolverApiKeyMasked: maskSecret(turnstileSolverConfig.apiKey),
    turnstileSolverTimeoutSeconds: turnstileSolverConfig.timeoutSeconds,
    balanceRefreshCron: config.balanceRefreshCron,
    logCleanupCron: config.logCleanupCron,
    logCleanupUsageLogsEnabled: config.logCleanupUsageLogsEnabled,
    logCleanupProgramLogsEnabled: config.logCleanupProgramLogsEnabled,
    logCleanupRetentionDays: config.logCleanupRetentionDays,
    sensitiveWordDetectionEnabled,
    antiProbeMinTextLength,
    codexUpstreamWebsocketEnabled: config.codexUpstreamWebsocketEnabled,
    streamIncludeUsageEnabled: config.streamIncludeUsageEnabled,
    contextAwareRouting: config.contextAwareRouting,
    contextRoutingMarginPct: config.contextRoutingMarginPct,
    contextRoutingDefaultOutputTokens: config.contextRoutingDefaultOutputTokens,
    responsesCompactFallbackToResponsesEnabled: config.responsesCompactFallbackToResponsesEnabled,
    disableCrossProtocolFallback: config.disableCrossProtocolFallback,
    proxySessionChannelConcurrencyLimit: config.proxySessionChannelConcurrencyLimit,
    proxySessionChannelQueueWaitMs: config.proxySessionChannelQueueWaitMs,
    proxyDebugTraceEnabled: config.proxyDebugTraceEnabled,
    proxyDebugCaptureHeaders: config.proxyDebugCaptureHeaders,
    proxyDebugCaptureBodies: config.proxyDebugCaptureBodies,
    proxyDebugCaptureStreamChunks: config.proxyDebugCaptureStreamChunks,
    proxyDebugTargetSessionId: config.proxyDebugTargetSessionId,
    proxyDebugTargetClientKind: config.proxyDebugTargetClientKind,
    proxyDebugTargetModel: config.proxyDebugTargetModel,
    proxyDebugRetentionHours: config.proxyDebugRetentionHours,
    proxyDebugMaxBodyBytes: config.proxyDebugMaxBodyBytes,
    routingFallbackUnitCost: config.routingFallbackUnitCost,
    proxyFirstByteTimeoutSec: config.proxyFirstByteTimeoutSec,
    proxyFirstByteWindowFloorSec: config.proxyFirstByteWindowFloorSec,
    proxyRouteProbeRate: config.proxyRouteProbeRate,
    proxyConcurrencySpreadEnabled: config.proxyConcurrencySpreadEnabled,
    tokenRouterFailureCooldownMaxSec: config.tokenRouterFailureCooldownMaxSec,
    routeProbabilityFloor: config.routeProbabilityFloor ?? 0.05,
    routeQuotaExhaustionExclude: config.routeQuotaExhaustionExclude !== false,
    routingWeights: config.routingWeights,
    defaultRoutingStrategy: config.defaultRoutingStrategy,
    webhookUrl: config.webhookUrl,
    // Masked like every other notification secret (serverChan/telegram/smtp):
    // the runtime GET is read by the console and must not echo the raw secret.
    webhookSecretMasked: maskSecret(config.webhookSecret),
    webhookEnabled: config.webhookEnabled,
    notifyChannels: config.notifyChannels.map((c) => ({
      id: c.id,
      url: c.url,
      enabled: c.enabled,
      label: c.label,
      kind: c.kind,
      secret: c.secret ? maskSecret(c.secret) : '',
    })),
    serverChanEnabled: config.serverChanEnabled,
    serverChanKeyMasked: maskSecret(config.serverChanKey),
    telegramEnabled: config.telegramEnabled,
    telegramApiBaseUrl: config.telegramApiBaseUrl,
    telegramBotTokenMasked: maskSecret(config.telegramBotToken),
    telegramChatId: config.telegramChatId,
    telegramMessageThreadId: config.telegramMessageThreadId,
    smtpEnabled: config.smtpEnabled,
    smtpHost: config.smtpHost,
    smtpPort: config.smtpPort,
    smtpSecure: config.smtpSecure,
    smtpUser: config.smtpUser,
    smtpPassMasked: maskSecret(config.smtpPass),
    smtpFrom: config.smtpFrom,
    smtpTo: config.smtpTo,
    notifyCooldownSec: config.notifyCooldownSec,
    adminIpAllowlist: config.adminIpAllowlist,
    tunnelDashboardAccess: config.tunnelDashboardAccess,
    tunnelEnabled: config.tunnelEnabled,
    currentAdminIp,
    // Authoritative answer for UI locking: whether THIS request arrived through
    // the public tunnel. The console must not re-derive this from the hostname.
    tunnelClientView,
    serverTimeZone: getResolvedTimeZone(),
    payloadRules: config.payloadRules,
    redaction: config.redaction,
    proxyErrorKeywords: config.proxyErrorKeywords,
    proxyEmptyContentFailEnabled: config.proxyEmptyContentFailEnabled,
  };
}

export async function settingsRoutes(app: FastifyInstance) {
  await app.get('/api/settings/runtime', async (request) => {
    const currentAdminIp = getTrustedClientIp(request);
    return getRuntimeSettingsResponse(currentAdminIp, isTunnelAdminRequest(request));
  });

  // User profile (display name) persisted in the settings table.
  app.get('/api/settings/profile', async () => {
    const row = await db.select({ value: schema.settings.value })
      .from(schema.settings)
      .where(eq(schema.settings.key, 'user_profile'))
      .get();
    let name = '管理员';
    try {
      // upsertSetting JSON-encodes the value, so a single parse yields the
      // object. Legacy rows may be double-encoded, so unwrap a string result.
      let parsed: unknown = JSON.parse(String(row?.value ?? '{}'));
      if (typeof parsed === 'string') parsed = JSON.parse(parsed);
      const candidate = (parsed as { name?: unknown } | null)?.name;
      if (typeof candidate === 'string' && candidate.trim()) {
        name = candidate.trim();
      }
    } catch { /* fall back to default */ }
    return { name };
  });

  app.put<{ Body: unknown }>('/api/settings/profile', async (request, reply) => {
    const body = (request.body ?? {}) as Record<string, unknown>;
    const rawName = typeof body?.name === 'string' ? body.name.trim() : '';
    if (!rawName) {
      return reply.code(400).send({ success: false, message: '用户名不能为空' });
    }
    if (Array.from(rawName).length > 24) {
      return reply.code(400).send({ success: false, message: '用户名最多 24 个字符' });
    }
    await upsertSetting('user_profile', { name: rawName });
    return { success: true, name: rawName };
  });

  app.put<{ Body: unknown }>('/api/settings/runtime', async (request, reply) => {
    const parsedBody = parseRuntimeSettingsPayload(request.body);
    if (!parsedBody.success) {
      return reply.code(400).send({
        success: false,
        message: parsedBody.error,
      });
    }

    const body = parsedBody.data as RuntimeSettingsBody;
    const changedLabels: string[] = [];
    const currentRequestIp = getTrustedClientIp(request);

    // Tunnel clients must not change session/security or tunnel access policy.
    if (isTunnelAdminRequest(request)) {
      const blockedSecurityKeys = [
        body.adminIpAllowlist !== undefined ? 'adminIpAllowlist' : null,
        body.tunnelDashboardAccess !== undefined ? 'tunnelDashboardAccess' : null,
      ].filter(Boolean);
      if (blockedSecurityKeys.length > 0) {
        return reply.code(403).send({
          success: false,
          message: `通过公网隧道时不允许修改会话与安全设置（${blockedSecurityKeys.join(', ')}）。请在本机/内网控制台操作。`,
        });
      }
    }
    let pendingPayloadRules: typeof config.payloadRules | undefined;
    let pendingRedaction: RedactionSettings | undefined;

    const webhookTouched = body.webhookUrl !== undefined || body.webhookEnabled !== undefined;
    const nextWebhookUrl = body.webhookUrl !== undefined
      ? String(body.webhookUrl || '').trim()
      : config.webhookUrl;
    const nextWebhookEnabled = body.webhookEnabled !== undefined
      ? !!body.webhookEnabled
      : config.webhookEnabled;
    if (webhookTouched && nextWebhookEnabled) {
      if (!nextWebhookUrl) {
        return reply.code(400).send({ success: false, message: 'Webhook URL 不能为空（启用 Webhook 时）' });
      }
      if (!isValidHttpUrl(nextWebhookUrl)) {
        return reply.code(400).send({ success: false, message: 'Webhook URL 无效，请填写 http/https 地址' });
      }
    }

    const notifyChannelsTouched = body.notifyChannels !== undefined;
    if (notifyChannelsTouched) {
      const seen = new Set<string>();
      for (const row of (body.notifyChannels ?? []) as Array<{ id?: unknown; url?: unknown; enabled?: unknown }>) {
        if (typeof row?.id !== 'string' || !row.id.trim()) {
          return reply.code(400).send({ success: false, message: '推送通道缺少 id' });
        }
        if (seen.has(row.id)) {
          return reply.code(400).send({ success: false, message: '推送通道 id 重复' });
        }
        seen.add(row.id);
        const channelUrl = String(row.url || '').trim();
        if (row.enabled && !channelUrl) {
          return reply.code(400).send({ success: false, message: '启用的推送通道必须填写地址' });
        }
        if (channelUrl && !isValidHttpUrl(channelUrl)) {
          return reply.code(400).send({ success: false, message: '推送通道地址无效，请填写 http/https 地址' });
        }
      }
    }

    const telegramTouched = body.telegramEnabled !== undefined
      || body.telegramApiBaseUrl !== undefined
      || body.telegramBotToken !== undefined
      || body.telegramChatId !== undefined
      || body.telegramMessageThreadId !== undefined;
    const nextTelegramEnabled = body.telegramEnabled !== undefined
      ? !!body.telegramEnabled
      : config.telegramEnabled;
    const nextTelegramApiBaseUrl = body.telegramApiBaseUrl !== undefined
      ? normalizeTelegramApiBaseUrl(body.telegramApiBaseUrl)
      : config.telegramApiBaseUrl;
    const nextTelegramBotToken = body.telegramBotToken !== undefined
      ? String(body.telegramBotToken || '').trim()
      : config.telegramBotToken;
    const nextTelegramChatId = body.telegramChatId !== undefined
      ? String(body.telegramChatId || '').trim()
      : config.telegramChatId;
    const nextTelegramMessageThreadId = body.telegramMessageThreadId !== undefined
      ? normalizeTelegramMessageThreadId(body.telegramMessageThreadId)
      : config.telegramMessageThreadId;
    if (telegramTouched && nextTelegramEnabled) {
      if (!nextTelegramBotToken) {
        return reply.code(400).send({ success: false, message: 'Telegram Bot Token 不能为空（启用 Telegram 时）' });
      }
      if (!nextTelegramBotToken.includes(':')) {
        return reply.code(400).send({ success: false, message: 'Telegram Bot Token 格式无效（示例：123456:abcDEF）' });
      }
      if (!nextTelegramChatId) {
        return reply.code(400).send({ success: false, message: 'Telegram Chat ID 不能为空（启用 Telegram 时）' });
      }
      if (nextTelegramMessageThreadId && !isValidTelegramMessageThreadId(nextTelegramMessageThreadId)) {
        return reply.code(400).send({ success: false, message: 'Telegram Topic ID 格式无效，需要正整数' });
      }
      if (nextTelegramApiBaseUrl && !isValidHttpUrl(nextTelegramApiBaseUrl)) {
        return reply.code(400).send({ success: false, message: 'Telegram API Base URL 无效，请填写 http/https 地址' });
      }
    } else if (body.telegramApiBaseUrl !== undefined && nextTelegramApiBaseUrl && !isValidHttpUrl(nextTelegramApiBaseUrl)) {
      return reply.code(400).send({ success: false, message: 'Telegram API Base URL 无效，请填写 http/https 地址' });
    } else if (body.telegramMessageThreadId !== undefined && nextTelegramMessageThreadId && !isValidTelegramMessageThreadId(nextTelegramMessageThreadId)) {
      return reply.code(400).send({ success: false, message: 'Telegram Topic ID 格式无效，需要正整数' });
    }

    const checkinScheduleTouched = body.checkinCron !== undefined
      || body.checkinScheduleMode !== undefined
      || body.checkinIntervalHours !== undefined;

    if (body.checkinCron !== undefined) {
      if (!cron.validate(body.checkinCron)) {
        return reply.code(400).send({ success: false, message: '签到 Cron 表达式无效' });
      }
      if (body.checkinCron !== config.checkinCron) {
        changedLabels.push(`签到 Cron（${config.checkinCron} -> ${body.checkinCron}）`);
      }
    }

    if (body.checkinScheduleMode !== undefined) {
      if (body.checkinScheduleMode !== 'cron' && body.checkinScheduleMode !== 'interval') {
        return reply.code(400).send({ success: false, message: '签到方式无效：仅支持 cron 或 interval' });
      }
      if (body.checkinScheduleMode !== config.checkinScheduleMode) {
        changedLabels.push('签到方式');
      }
      config.checkinScheduleMode = body.checkinScheduleMode;
    }

    if (body.checkinIntervalHours !== undefined) {
      const intervalHours = Number(body.checkinIntervalHours);
      if (!Number.isFinite(intervalHours) || intervalHours < 1 || intervalHours > 24) {
        return reply.code(400).send({ success: false, message: '签到间隔必须是 1 到 24 的整数小时' });
      }
      const nextIntervalHours = Math.trunc(intervalHours);
      if (nextIntervalHours !== config.checkinIntervalHours) {
        changedLabels.push(`签到间隔（${config.checkinIntervalHours}h -> ${nextIntervalHours}h）`);
      }
      config.checkinIntervalHours = nextIntervalHours;
    }

    if (checkinScheduleTouched) {
      const nextCheckinCron = body.checkinCron !== undefined ? body.checkinCron : config.checkinCron;
      const nextCheckinScheduleMode: 'cron' | 'interval' = body.checkinScheduleMode !== undefined
        ? body.checkinScheduleMode
        : config.checkinScheduleMode;
      const nextCheckinIntervalHours = body.checkinIntervalHours !== undefined
        ? Math.trunc(Number(body.checkinIntervalHours))
        : config.checkinIntervalHours;

      updateCheckinSchedule({
        mode: nextCheckinScheduleMode,
        cronExpr: nextCheckinCron,
        intervalHours: nextCheckinIntervalHours,
      });
      config.checkinCron = nextCheckinCron;
      config.checkinScheduleMode = nextCheckinScheduleMode;
      config.checkinIntervalHours = nextCheckinIntervalHours;
      await upsertSetting('checkin_cron', config.checkinCron);
      await upsertSetting('checkin_schedule_mode', config.checkinScheduleMode);
      await upsertSetting('checkin_interval_hours', config.checkinIntervalHours);
    }

    // Turnstile solver: settings-table JSON `turnstile_solver_config`
    // ({ enabled, baseUrl, apiKey, timeoutSeconds }). apiKey is optional —
    // self-hosted solvers (turnstile-solver container, jsdom-based) usually
    // require no auth, only hosted cloud services need a key.
    const turnstileSolverTouched = body.turnstileSolverEnabled !== undefined
      || body.turnstileSolverBaseUrl !== undefined
      || body.turnstileSolverApiKey !== undefined
      || body.turnstileSolverTimeoutSeconds !== undefined;
    if (turnstileSolverTouched) {
      const prev = await readTurnstileSolverConfig();
      const nextEnabled = body.turnstileSolverEnabled !== undefined
        ? !!body.turnstileSolverEnabled
        : prev.enabled;
      // baseUrl is required whenever the solver is enabled. Empty body value
      // means "keep the current one" (same convention as notification secrets).
      const nextBaseUrl = body.turnstileSolverBaseUrl !== undefined
        ? String(body.turnstileSolverBaseUrl || '').trim()
        : prev.baseUrl;
      if (nextEnabled && !nextBaseUrl) {
        return reply.code(400).send({ success: false, message: '启用 Turnstile 过盾时求解器地址不能为空' });
      }
      if (nextBaseUrl && !isValidHttpUrl(nextBaseUrl)) {
        return reply.code(400).send({ success: false, message: 'Turnstile 求解器地址无效，请填写 http/https 地址' });
      }
      // Only a freshly typed key replaces the stored one; masked/empty input
      // preserves the existing key (mirrors webhookSecret handling).
      const nextApiKey = body.turnstileSolverApiKey !== undefined && body.turnstileSolverApiKey.trim()
        ? String(body.turnstileSolverApiKey).trim()
        : prev.apiKey;
      const nextTimeoutSeconds = body.turnstileSolverTimeoutSeconds !== undefined
        ? Math.min(180, Math.max(15, Math.trunc(Number(body.turnstileSolverTimeoutSeconds) || 60)))
        : prev.timeoutSeconds;
      if (nextEnabled) {
        const changed = JSON.stringify({ enabled: prev.enabled, baseUrl: prev.baseUrl, timeoutSeconds: prev.timeoutSeconds })
          !== JSON.stringify({ enabled: nextEnabled, baseUrl: nextBaseUrl, timeoutSeconds: nextTimeoutSeconds })
          || (body.turnstileSolverApiKey !== undefined && body.turnstileSolverApiKey.trim() !== '');
        if (changed) changedLabels.push(`Turnstile 过盾求解器（${nextBaseUrl}）`);
      }
      await upsertSetting('turnstile_solver_config', {
        enabled: nextEnabled,
        baseUrl: nextBaseUrl,
        apiKey: nextApiKey,
        timeoutSeconds: nextTimeoutSeconds,
      });
    }

    if (body.balanceRefreshCron !== undefined) {
      if (!cron.validate(body.balanceRefreshCron)) {
        return reply.code(400).send({ success: false, message: '余额刷新 Cron 表达式无效' });
      }
      if (body.balanceRefreshCron !== config.balanceRefreshCron) {
        changedLabels.push(`余额刷新 Cron（${config.balanceRefreshCron} -> ${body.balanceRefreshCron}）`);
      }
      updateBalanceRefreshCron(body.balanceRefreshCron);
      await upsertSetting('balance_refresh_cron', body.balanceRefreshCron);
    }

    const logCleanupTouched =
      body.logCleanupCron !== undefined
      || body.logCleanupUsageLogsEnabled !== undefined
      || body.logCleanupProgramLogsEnabled !== undefined
      || body.logCleanupRetentionDays !== undefined;

    if (logCleanupTouched) {
      const nextLogCleanupCron = body.logCleanupCron !== undefined
        ? String(body.logCleanupCron || '').trim()
        : config.logCleanupCron;
      if (!cron.validate(nextLogCleanupCron)) {
        return reply.code(400).send({ success: false, message: '日志清理 Cron 表达式无效' });
      }

      const rawRetentionDays = body.logCleanupRetentionDays !== undefined
        ? Number(body.logCleanupRetentionDays)
        : config.logCleanupRetentionDays;
      if (!Number.isFinite(rawRetentionDays) || rawRetentionDays < 1) {
        return reply.code(400).send({ success: false, message: '日志清理保留天数必须是大于等于 1 的整数' });
      }
      const nextLogCleanupRetentionDays = normalizeLogCleanupRetentionDays(rawRetentionDays);
      const nextUsageLogsEnabled = body.logCleanupUsageLogsEnabled !== undefined
        ? !!body.logCleanupUsageLogsEnabled
        : config.logCleanupUsageLogsEnabled;
      const nextProgramLogsEnabled = body.logCleanupProgramLogsEnabled !== undefined
        ? !!body.logCleanupProgramLogsEnabled
        : config.logCleanupProgramLogsEnabled;

      if (nextLogCleanupCron !== config.logCleanupCron) {
        changedLabels.push(`日志清理 Cron（${config.logCleanupCron} -> ${nextLogCleanupCron}）`);
      }
      if (nextUsageLogsEnabled !== config.logCleanupUsageLogsEnabled) {
        changedLabels.push(`自动清理使用日志（${config.logCleanupUsageLogsEnabled ? '开启' : '关闭'} -> ${nextUsageLogsEnabled ? '开启' : '关闭'}）`);
      }
      if (nextProgramLogsEnabled !== config.logCleanupProgramLogsEnabled) {
        changedLabels.push(`自动清理程序日志（${config.logCleanupProgramLogsEnabled ? '开启' : '关闭'} -> ${nextProgramLogsEnabled ? '开启' : '关闭'}）`);
      }
      if (nextLogCleanupRetentionDays !== config.logCleanupRetentionDays) {
        changedLabels.push(`日志清理保留天数（${config.logCleanupRetentionDays} -> ${nextLogCleanupRetentionDays}）`);
      }

      config.logCleanupConfigured = true;
      updateLogCleanupSettings({
        cronExpr: nextLogCleanupCron,
        usageLogsEnabled: nextUsageLogsEnabled,
        programLogsEnabled: nextProgramLogsEnabled,
        retentionDays: nextLogCleanupRetentionDays,
      });
      stopProxyLogRetentionService();
      await upsertSetting('log_cleanup_cron', nextLogCleanupCron);
      await upsertSetting('log_cleanup_usage_logs_enabled', nextUsageLogsEnabled);
      await upsertSetting('log_cleanup_program_logs_enabled', nextProgramLogsEnabled);
      await upsertSetting('log_cleanup_retention_days', nextLogCleanupRetentionDays);
    }

    if (body.payloadRules !== undefined) {
      const parsedPayloadRules = parsePayloadRulesConfigInput(body.payloadRules);
      if (!parsedPayloadRules.success) {
        return reply.code(400).send({
          success: false,
          message: parsedPayloadRules.message,
        });
      }

      const previousRules = JSON.stringify(config.payloadRules);
      const nextRules = JSON.stringify(parsedPayloadRules.normalized);
      if (previousRules !== nextRules) {
        changedLabels.push('Payload 规则');
      }
      pendingPayloadRules = parsedPayloadRules.normalized;
    }

    if (body.redaction !== undefined) {
      let nextRedaction: RedactionSettings;
      try {
        nextRedaction = normalizeRedactionSettings(body.redaction);
      } catch (error) {
        return reply.code(400).send({
          success: false,
          message: error instanceof Error ? error.message : String(error),
        });
      }
      if (JSON.stringify(nextRedaction) !== JSON.stringify(config.redaction)) {
        changedLabels.push('隐私脱敏设置');
      }
      pendingRedaction = nextRedaction;
    }

    if (body.sensitiveWordDetectionEnabled !== undefined) {
      const nextValue = !!body.sensitiveWordDetectionEnabled;
      const { setGlobalSensitiveWordDetection, resolveGlobalSensitiveWordDetection } = await import('../../services/sensitiveWordDetectionService.js');
      const prevValue = await resolveGlobalSensitiveWordDetection();
      if (nextValue !== prevValue) {
        changedLabels.push(nextValue ? '开启敏感词检测' : '关闭敏感词检测');
      }
      await setGlobalSensitiveWordDetection(nextValue);
    }

    if (body.antiProbeMinTextLength !== undefined) {
      const { setAntiProbeMinTextLength, resolveAntiProbeMinTextLength } = await import('../../services/sensitiveWordDetectionService.js');
      const prevValue = await resolveAntiProbeMinTextLength();
      const nextValue = await setAntiProbeMinTextLength(body.antiProbeMinTextLength);
      if (nextValue !== prevValue) {
        changedLabels.push(`反探测短文本阈值设置为 ${nextValue}`);
      }
    }

    if (body.codexUpstreamWebsocketEnabled !== undefined) {
      let nextValue = false;
      try {
        nextValue = parseBooleanFlag(body.codexUpstreamWebsocketEnabled, 'Codex 上游 WebSocket 开关');
      } catch (err) {
        const errMessage = err instanceof Error ? err.message : String(err);
        return reply.code(400).send({
          success: false,
          message: errMessage || 'Codex 上游 WebSocket 开关格式无效',
        });
      }

      if (nextValue !== config.codexUpstreamWebsocketEnabled) {
        changedLabels.push('Codex 上游 WebSocket 默认策略');
      }
      config.codexUpstreamWebsocketEnabled = nextValue;
      await upsertSetting('codex_upstream_websocket_enabled', config.codexUpstreamWebsocketEnabled);
    }

    if (body.streamIncludeUsageEnabled !== undefined) {
      let nextValue = true;
      try {
        nextValue = parseBooleanFlag(body.streamIncludeUsageEnabled, '流式用量注入（include_usage）开关');
      } catch (err) {
        const errMessage = err instanceof Error ? err.message : String(err);
        return reply.code(400).send({
          success: false,
          message: errMessage || '流式用量注入（include_usage）开关格式无效',
        });
      }

      if (nextValue !== config.streamIncludeUsageEnabled) {
        changedLabels.push('流式用量注入（include_usage）策略');
      }
      config.streamIncludeUsageEnabled = nextValue;
      await upsertSetting('stream_include_usage_enabled', config.streamIncludeUsageEnabled);
    }

    if (body.contextAwareRouting !== undefined) {
      const nextMode = body.contextAwareRouting;
      if (nextMode !== 'off' && nextMode !== 'exclude_known' && nextMode !== 'strict') {
        return reply.code(400).send({
          success: false,
          message: '上下文感知路由模式无效（可选 off / exclude_known / strict）',
        });
      }
      if (nextMode !== config.contextAwareRouting) {
        changedLabels.push('上下文感知路由策略');
      }
      config.contextAwareRouting = nextMode;
      await upsertSetting('context_aware_routing', config.contextAwareRouting);
    }

    if (body.contextRoutingMarginPct !== undefined) {
      const nextMargin = Number(body.contextRoutingMarginPct);
      if (!Number.isFinite(nextMargin) || nextMargin < 0 || nextMargin > 50) {
        return reply.code(400).send({
          success: false,
          message: '上下文路由安全余量无效（0-50 的百分比）',
        });
      }
      if (nextMargin !== config.contextRoutingMarginPct) {
        changedLabels.push('上下文路由安全余量');
      }
      config.contextRoutingMarginPct = nextMargin;
      await upsertSetting('context_routing_margin_pct', config.contextRoutingMarginPct);
    }

    if (body.contextRoutingDefaultOutputTokens !== undefined) {
      const nextDefault = Number(body.contextRoutingDefaultOutputTokens);
      if (!Number.isFinite(nextDefault) || nextDefault < 0) {
        return reply.code(400).send({
          success: false,
          message: '上下文路由默认输出预算无效（需 >= 0）',
        });
      }
      if (nextDefault !== config.contextRoutingDefaultOutputTokens) {
        changedLabels.push('上下文路由默认输出预算');
      }
      config.contextRoutingDefaultOutputTokens = Math.trunc(nextDefault);
      await upsertSetting('context_routing_default_output_tokens', config.contextRoutingDefaultOutputTokens);
    }

    if (body.responsesCompactFallbackToResponsesEnabled !== undefined) {
      let nextValue = false;
      try {
        nextValue = parseBooleanFlag(body.responsesCompactFallbackToResponsesEnabled, 'Compact 回退到 Responses 开关');
      } catch (err) {
        const errMessage = err instanceof Error ? err.message : String(err);
        return reply.code(400).send({
          success: false,
          message: errMessage || 'Compact 回退到 Responses 开关格式无效',
        });
      }

      if (nextValue !== config.responsesCompactFallbackToResponsesEnabled) {
        changedLabels.push('Compact 不支持时回退到普通 Responses');
      }
      config.responsesCompactFallbackToResponsesEnabled = nextValue;
      await upsertSetting('responses_compact_fallback_to_responses_enabled', config.responsesCompactFallbackToResponsesEnabled);
    }

    if (body.disableCrossProtocolFallback !== undefined) {
      let nextValue = false;
      try {
        nextValue = parseBooleanFlag(body.disableCrossProtocolFallback, '跨协议回退开关');
      } catch (err) {
        const errMessage = err instanceof Error ? err.message : String(err);
        return reply.code(400).send({
          success: false,
          message: errMessage || '跨协议回退开关格式无效',
        });
      }

      if (nextValue !== config.disableCrossProtocolFallback) {
        changedLabels.push('失败时不尝试其他协议');
      }
      config.disableCrossProtocolFallback = nextValue;
      await upsertSetting('disable_cross_protocol_fallback', config.disableCrossProtocolFallback);
    }

    if (body.proxySessionChannelConcurrencyLimit !== undefined) {
      const limit = Number(body.proxySessionChannelConcurrencyLimit);
      if (!Number.isFinite(limit) || limit < 0) {
        return reply.code(400).send({ success: false, message: '会话通道并发上限必须是大于等于 0 的整数' });
      }
      const nextLimit = Math.trunc(limit);
      if (nextLimit !== config.proxySessionChannelConcurrencyLimit) {
        changedLabels.push(`会话通道并发上限（${config.proxySessionChannelConcurrencyLimit} -> ${nextLimit}）`);
      }
      config.proxySessionChannelConcurrencyLimit = nextLimit;
      await upsertSetting('proxy_session_channel_concurrency_limit', config.proxySessionChannelConcurrencyLimit);
    }

    if (body.proxySessionChannelQueueWaitMs !== undefined) {
      const rawQueueWaitMs = Number(body.proxySessionChannelQueueWaitMs);
      if (!Number.isFinite(rawQueueWaitMs) || rawQueueWaitMs < 0) {
        return reply.code(400).send({ success: false, message: '会话通道排队等待时间必须是大于等于 0 的整数毫秒' });
      }
      const nextQueueWaitMs = Math.trunc(rawQueueWaitMs);
      if (nextQueueWaitMs !== config.proxySessionChannelQueueWaitMs) {
        changedLabels.push(`会话通道排队等待（${config.proxySessionChannelQueueWaitMs}ms -> ${nextQueueWaitMs}ms）`);
      }
      config.proxySessionChannelQueueWaitMs = nextQueueWaitMs;
      await upsertSetting('proxy_session_channel_queue_wait_ms', config.proxySessionChannelQueueWaitMs);
    }

    if (body.proxyDebugTraceEnabled !== undefined) {
      let nextValue = false;
      try {
        nextValue = parseBooleanFlag(body.proxyDebugTraceEnabled, '代理调试追踪开关');
      } catch (err) {
        const errMessage = err instanceof Error ? err.message : String(err);
        return reply.code(400).send({
          success: false,
          message: errMessage || '代理调试追踪开关格式无效',
        });
      }
      if (nextValue !== config.proxyDebugTraceEnabled) {
        changedLabels.push('代理调试追踪');
      }
      config.proxyDebugTraceEnabled = nextValue;
      await upsertSetting('proxy_debug_trace_enabled', config.proxyDebugTraceEnabled);
    }

    if (body.proxyDebugCaptureHeaders !== undefined) {
      let nextValue = false;
      try {
        nextValue = parseBooleanFlag(body.proxyDebugCaptureHeaders, '代理调试请求头采集');
      } catch (err) {
        const errMessage = err instanceof Error ? err.message : String(err);
        return reply.code(400).send({
          success: false,
          message: errMessage || '代理调试请求头采集格式无效',
        });
      }
      if (nextValue !== config.proxyDebugCaptureHeaders) {
        changedLabels.push('代理调试请求头采集');
      }
      config.proxyDebugCaptureHeaders = nextValue;
      await upsertSetting('proxy_debug_capture_headers', config.proxyDebugCaptureHeaders);
    }

    if (body.proxyDebugCaptureBodies !== undefined) {
      let nextValue = false;
      try {
        nextValue = parseBooleanFlag(body.proxyDebugCaptureBodies, '代理调试请求体采集');
      } catch (err) {
        const errMessage = err instanceof Error ? err.message : String(err);
        return reply.code(400).send({
          success: false,
          message: errMessage || '代理调试请求体采集格式无效',
        });
      }
      if (nextValue !== config.proxyDebugCaptureBodies) {
        changedLabels.push('代理调试请求体采集');
      }
      config.proxyDebugCaptureBodies = nextValue;
      await upsertSetting('proxy_debug_capture_bodies', config.proxyDebugCaptureBodies);
    }

    if (body.proxyDebugCaptureStreamChunks !== undefined) {
      let nextValue = false;
      try {
        nextValue = parseBooleanFlag(body.proxyDebugCaptureStreamChunks, '代理调试流式分片采集');
      } catch (err) {
        const errMessage = err instanceof Error ? err.message : String(err);
        return reply.code(400).send({
          success: false,
          message: errMessage || '代理调试流式分片采集格式无效',
        });
      }
      if (nextValue !== config.proxyDebugCaptureStreamChunks) {
        changedLabels.push('代理调试流式分片采集');
      }
      config.proxyDebugCaptureStreamChunks = nextValue;
      await upsertSetting('proxy_debug_capture_stream_chunks', config.proxyDebugCaptureStreamChunks);
    }

    if (body.proxyDebugTargetSessionId !== undefined) {
      const nextValue = String(body.proxyDebugTargetSessionId || '').trim();
      if (nextValue !== config.proxyDebugTargetSessionId) {
        changedLabels.push('代理调试目标会话');
      }
      config.proxyDebugTargetSessionId = nextValue;
      await upsertSetting('proxy_debug_target_session_id', config.proxyDebugTargetSessionId);
    }

    if (body.proxyDebugTargetClientKind !== undefined) {
      const nextValue = String(body.proxyDebugTargetClientKind || '').trim();
      if (nextValue !== config.proxyDebugTargetClientKind) {
        changedLabels.push('代理调试目标客户端');
      }
      config.proxyDebugTargetClientKind = nextValue;
      await upsertSetting('proxy_debug_target_client_kind', config.proxyDebugTargetClientKind);
    }

    if (body.proxyDebugTargetModel !== undefined) {
      const nextValue = String(body.proxyDebugTargetModel || '').trim();
      if (nextValue !== config.proxyDebugTargetModel) {
        changedLabels.push('代理调试目标模型');
      }
      config.proxyDebugTargetModel = nextValue;
      await upsertSetting('proxy_debug_target_model', config.proxyDebugTargetModel);
    }

    if (body.proxyDebugRetentionHours !== undefined) {
      const retentionHours = Number(body.proxyDebugRetentionHours);
      if (!Number.isFinite(retentionHours) || retentionHours < 1) {
        return reply.code(400).send({ success: false, message: '代理调试保留时长必须是大于等于 1 的整数小时' });
      }
      const nextValue = Math.trunc(retentionHours);
      if (nextValue !== config.proxyDebugRetentionHours) {
        changedLabels.push(`代理调试保留时长（${config.proxyDebugRetentionHours}h -> ${nextValue}h）`);
      }
      config.proxyDebugRetentionHours = nextValue;
      await upsertSetting('proxy_debug_retention_hours', config.proxyDebugRetentionHours);
    }

    if (body.proxyDebugMaxBodyBytes !== undefined) {
      const maxBodyBytes = Number(body.proxyDebugMaxBodyBytes);
      if (!Number.isFinite(maxBodyBytes) || maxBodyBytes < 1024) {
        return reply.code(400).send({ success: false, message: '代理调试抓取体积上限必须是大于等于 1024 的整数字节' });
      }
      const nextValue = Math.trunc(maxBodyBytes);
      if (nextValue !== config.proxyDebugMaxBodyBytes) {
        changedLabels.push(`代理调试抓取体积上限（${config.proxyDebugMaxBodyBytes}B -> ${nextValue}B）`);
      }
      config.proxyDebugMaxBodyBytes = nextValue;
      await upsertSetting('proxy_debug_max_body_bytes', config.proxyDebugMaxBodyBytes);
    }

    if (body.proxyErrorKeywords !== undefined) {
      let nextKeywords: string[] = [];
      try {
        nextKeywords = parseProxyErrorKeywords(body.proxyErrorKeywords);
      } catch (err) {
        const errMessage = err instanceof Error ? err.message : String(err);
        return reply.code(400).send({
          success: false,
          message: errMessage || '上游错误关键词格式无效',
        });
      }

      if (JSON.stringify(nextKeywords) !== JSON.stringify(config.proxyErrorKeywords || [])) {
        changedLabels.push('上游错误关键词');
      }
      config.proxyErrorKeywords = nextKeywords;
      await upsertSetting('proxy_error_keywords', config.proxyErrorKeywords);
    }

    if (body.proxyEmptyContentFailEnabled !== undefined) {
      let nextValue = false;
      try {
        nextValue = parseBooleanFlag(body.proxyEmptyContentFailEnabled, '空内容判定失败开关');
      } catch (err) {
        const errMessage = err instanceof Error ? err.message : String(err);
        return reply.code(400).send({
          success: false,
          message: errMessage || '空内容判定失败开关格式无效',
        });
      }

      if (nextValue !== config.proxyEmptyContentFailEnabled) {
        changedLabels.push('空内容判定失败');
      }
      config.proxyEmptyContentFailEnabled = nextValue;
      await upsertSetting('proxy_empty_content_fail_enabled', config.proxyEmptyContentFailEnabled);
    }

    if (body.webhookUrl !== undefined) {
      if (String(body.webhookUrl || '').trim() !== config.webhookUrl) {
        changedLabels.push('Webhook 地址');
      }
      config.webhookUrl = String(body.webhookUrl || '').trim();
      await upsertSetting('webhook_url', config.webhookUrl);
    }

    if (body.webhookSecret !== undefined) {
      const nextSecret = String(body.webhookSecret || '').trim();
      if (nextSecret !== String(config.webhookSecret || '')) {
        changedLabels.push('Webhook 加签密钥');
      }
      config.webhookSecret = nextSecret;
      await upsertSetting('webhook_secret', nextSecret);
    }

    if (body.webhookEnabled !== undefined) {
      if (!!body.webhookEnabled !== config.webhookEnabled) {
        changedLabels.push('Webhook 开关');
      }
      config.webhookEnabled = !!body.webhookEnabled;
      await upsertSetting('webhook_enabled', config.webhookEnabled);
    }

    if (body.notifyChannels !== undefined) {
      const existingChannels = config.notifyChannels;
      const nextChannels = (body.notifyChannels ?? []).map((ch) => ({
        id: ch.id,
        url: String(ch.url || '').trim(),
        enabled: !!ch.enabled,
        label: typeof ch.label === 'string' ? ch.label.trim() : undefined,
        kind: ch.kind,
        secret: String(ch.secret || '').trim()
          || existingChannels.find((e) => e.id === ch.id)?.secret
          || '',
      }));
      if (JSON.stringify(nextChannels) !== JSON.stringify(existingChannels)) {
        changedLabels.push('推送通道');
      }
      config.notifyChannels = nextChannels;
      await upsertSetting('notify_channels', nextChannels);
    }

    if (body.serverChanEnabled !== undefined) {
      if (!!body.serverChanEnabled !== config.serverChanEnabled) {
        changedLabels.push('Server 酱开关');
      }
      config.serverChanEnabled = !!body.serverChanEnabled;
      await upsertSetting('serverchan_enabled', config.serverChanEnabled);
    }

    if (body.serverChanKey !== undefined) {
      if (String(body.serverChanKey || '').trim() !== config.serverChanKey) {
        changedLabels.push('Server 酱密钥');
      }
      config.serverChanKey = String(body.serverChanKey || '').trim();
      await upsertSetting('serverchan_key', config.serverChanKey);
    }

    if (body.telegramEnabled !== undefined) {
      if (!!body.telegramEnabled !== config.telegramEnabled) {
        changedLabels.push('Telegram 开关');
      }
      config.telegramEnabled = !!body.telegramEnabled;
      await upsertSetting('telegram_enabled', config.telegramEnabled);
    }

    if (body.telegramApiBaseUrl !== undefined) {
      const normalizedTelegramApiBaseUrl = normalizeTelegramApiBaseUrl(body.telegramApiBaseUrl);
      const nextTelegramApiBaseUrl = normalizedTelegramApiBaseUrl || 'https://api.telegram.org';
      if (nextTelegramApiBaseUrl !== config.telegramApiBaseUrl) {
        changedLabels.push('Telegram API Base URL');
      }
      config.telegramApiBaseUrl = nextTelegramApiBaseUrl;
      await upsertSetting('telegram_api_base_url', config.telegramApiBaseUrl);
    }

    if (body.telegramBotToken !== undefined) {
      if (String(body.telegramBotToken || '').trim() !== config.telegramBotToken) {
        changedLabels.push('Telegram Bot Token');
      }
      config.telegramBotToken = String(body.telegramBotToken || '').trim();
      await upsertSetting('telegram_bot_token', config.telegramBotToken);
    }

    if (body.telegramChatId !== undefined) {
      if (String(body.telegramChatId || '').trim() !== config.telegramChatId) {
        changedLabels.push('Telegram Chat ID');
      }
      config.telegramChatId = String(body.telegramChatId || '').trim();
      await upsertSetting('telegram_chat_id', config.telegramChatId);
    }

    if (body.telegramMessageThreadId !== undefined) {
      const nextTelegramMessageThreadId = normalizeTelegramMessageThreadId(body.telegramMessageThreadId);
      if (nextTelegramMessageThreadId !== config.telegramMessageThreadId) {
        changedLabels.push('Telegram Topic ID');
      }
      config.telegramMessageThreadId = nextTelegramMessageThreadId;
      await upsertSetting('telegram_message_thread_id', config.telegramMessageThreadId);
    }

    if (body.smtpEnabled !== undefined) {
      if (!!body.smtpEnabled !== config.smtpEnabled) {
        changedLabels.push('SMTP 开关');
      }
      config.smtpEnabled = !!body.smtpEnabled;
      await upsertSetting('smtp_enabled', config.smtpEnabled);
    }

    if (body.smtpHost !== undefined) {
      if (String(body.smtpHost || '').trim() !== config.smtpHost) {
        changedLabels.push('SMTP 主机');
      }
      config.smtpHost = String(body.smtpHost || '').trim();
      await upsertSetting('smtp_host', config.smtpHost);
    }

    if (body.smtpPort !== undefined) {
      const smtpPort = Number(body.smtpPort);
      if (!Number.isFinite(smtpPort) || smtpPort <= 0) {
        return reply.code(400).send({ success: false, message: 'SMTP 端口无效' });
      }
      if (Math.trunc(smtpPort) !== config.smtpPort) {
        changedLabels.push(`SMTP 端口（${config.smtpPort} -> ${Math.trunc(smtpPort)}）`);
      }
      config.smtpPort = Math.trunc(smtpPort);
      await upsertSetting('smtp_port', config.smtpPort);
    }

    if (body.smtpSecure !== undefined) {
      if (!!body.smtpSecure !== config.smtpSecure) {
        changedLabels.push('SMTP 安全连接');
      }
      config.smtpSecure = !!body.smtpSecure;
      await upsertSetting('smtp_secure', config.smtpSecure);
    }

    if (body.smtpUser !== undefined) {
      if (String(body.smtpUser || '').trim() !== config.smtpUser) {
        changedLabels.push('SMTP 用户');
      }
      config.smtpUser = String(body.smtpUser || '').trim();
      await upsertSetting('smtp_user', config.smtpUser);
    }

    if (body.smtpPass !== undefined) {
      if (String(body.smtpPass || '').trim() !== config.smtpPass) {
        changedLabels.push('SMTP 密码');
      }
      config.smtpPass = String(body.smtpPass || '').trim();
      await upsertSetting('smtp_pass', config.smtpPass);
    }

    if (body.smtpFrom !== undefined) {
      if (String(body.smtpFrom || '').trim() !== config.smtpFrom) {
        changedLabels.push('发件人地址');
      }
      config.smtpFrom = String(body.smtpFrom || '').trim();
      await upsertSetting('smtp_from', config.smtpFrom);
    }

    if (body.smtpTo !== undefined) {
      if (String(body.smtpTo || '').trim() !== config.smtpTo) {
        changedLabels.push('收件人地址');
      }
      config.smtpTo = String(body.smtpTo || '').trim();
      await upsertSetting('smtp_to', config.smtpTo);
    }

    if (body.notifyCooldownSec !== undefined) {
      const notifyCooldownSec = Number(body.notifyCooldownSec);
      if (!Number.isFinite(notifyCooldownSec) || notifyCooldownSec < 0) {
        return reply.code(400).send({ success: false, message: '告警冷静期必须是大于等于 0 的数字（秒）' });
      }
      const nextCooldown = Math.trunc(notifyCooldownSec);
      if (nextCooldown !== config.notifyCooldownSec) {
        changedLabels.push(`告警冷静期（${config.notifyCooldownSec}s -> ${nextCooldown}s）`);
      }
      config.notifyCooldownSec = nextCooldown;
      await upsertSetting('notify_cooldown_sec', config.notifyCooldownSec);
    }

    if (body.tunnelDashboardAccess !== undefined) {
      const next = !!body.tunnelDashboardAccess;
      if (next !== config.tunnelDashboardAccess) {
        changedLabels.push('tunnelDashboardAccess');
      }
      config.tunnelDashboardAccess = next;
      await upsertSetting('tunnel_dashboard_access', next);
    }

    if (body.adminIpAllowlist !== undefined) {
      const nextAllowlist = toStringList(body.adminIpAllowlist);
      const invalidAllowlistEntries = findInvalidIpAllowlistEntries(nextAllowlist);
      if (invalidAllowlistEntries.length > 0) {
        return reply.code(400).send({
          success: false,
          message: `保存失败：IP 白名单包含无效条目：${invalidAllowlistEntries.join(', ')}。请使用单个 IP 或 IPv4 CIDR 网段（例如 192.168.1.10 或 192.168.1.0/24）。`,
        });
      }
      if (nextAllowlist.length > 0 && !isIpAllowed(currentRequestIp, nextAllowlist)) {
        return reply.code(400).send({
          success: false,
          message: `保存失败：当前请求 IP（${currentRequestIp || 'unknown'}）不在新白名单中。请至少保留当前 IP，避免把自己锁出后台。`,
        });
      }
      if (JSON.stringify(nextAllowlist) !== JSON.stringify(config.adminIpAllowlist)) {
        changedLabels.push('管理端 IP 白名单');
      }
      config.adminIpAllowlist = nextAllowlist;
      await upsertSetting('admin_ip_allowlist', nextAllowlist);
    }

    if (body.routingWeights !== undefined) {
      const nextWeights: RoutingWeights = {
        baseWeightFactor: toPositiveNumberOrFallback(body.routingWeights.baseWeightFactor, config.routingWeights.baseWeightFactor),
        valueScoreFactor: toPositiveNumberOrFallback(body.routingWeights.valueScoreFactor, config.routingWeights.valueScoreFactor),
        costWeight: toPositiveNumberOrFallback(body.routingWeights.costWeight, config.routingWeights.costWeight),
        balanceWeight: toPositiveNumberOrFallback(body.routingWeights.balanceWeight, config.routingWeights.balanceWeight),
        usageWeight: toPositiveNumberOrFallback(body.routingWeights.usageWeight, config.routingWeights.usageWeight),
      };
      if (JSON.stringify(nextWeights) !== JSON.stringify(config.routingWeights)) {
        changedLabels.push('路由权重');
      }
      config.routingWeights = nextWeights;
      await upsertSetting('routing_weights', nextWeights);
    }

    if (body.defaultRoutingStrategy !== undefined) {
      const nextStrategy = normalizeRouteRoutingStrategy(body.defaultRoutingStrategy);
      if (nextStrategy !== config.defaultRoutingStrategy) {
        changedLabels.push(`全局路由策略（${config.defaultRoutingStrategy} -> ${nextStrategy}）`);
      }
      config.defaultRoutingStrategy = nextStrategy;
      await upsertSetting('default_routing_strategy', nextStrategy);
    }

    if (body.routingFallbackUnitCost !== undefined) {
      const nextRoutingFallbackUnitCost = Number(body.routingFallbackUnitCost);
      if (!Number.isFinite(nextRoutingFallbackUnitCost) || nextRoutingFallbackUnitCost <= 0) {
        return reply.code(400).send({ success: false, message: '无价模型默认单价必须是大于 0 的数字' });
      }
      const normalized = Math.max(1e-6, nextRoutingFallbackUnitCost);
      if (Math.abs(normalized - config.routingFallbackUnitCost) > 1e-12) {
        changedLabels.push(`无价模型默认单价（${config.routingFallbackUnitCost} -> ${normalized}）`);
      }
      config.routingFallbackUnitCost = normalized;
      await upsertSetting('routing_fallback_unit_cost', normalized);
    }

    if (body.proxyFirstByteTimeoutSec !== undefined) {
      const nextProxyFirstByteTimeoutSec = Number(body.proxyFirstByteTimeoutSec);
      if (!Number.isFinite(nextProxyFirstByteTimeoutSec) || nextProxyFirstByteTimeoutSec < 0) {
        return reply.code(400).send({ success: false, message: '首字超时必须是大于等于 0 的数字（秒）' });
      }
      const normalized = Math.max(0, Math.trunc(nextProxyFirstByteTimeoutSec));
      if (normalized !== config.proxyFirstByteTimeoutSec) {
        changedLabels.push(`首字超时（${config.proxyFirstByteTimeoutSec}s -> ${normalized}s）`);
      }
      config.proxyFirstByteTimeoutSec = normalized;
      await upsertSetting('proxy_first_byte_timeout_sec', normalized);
    }

    if (body.proxyFirstByteWindowFloorSec !== undefined) {
      const nextFloor = Number(body.proxyFirstByteWindowFloorSec);
      if (!Number.isFinite(nextFloor) || nextFloor < 0) {
        return reply.code(400).send({ success: false, message: '首字窗口下限必须是大于等于 0 的数字（秒）' });
      }
      const normalizedFloor = Math.max(0, Math.trunc(nextFloor));
      if (normalizedFloor !== config.proxyFirstByteWindowFloorSec) {
        changedLabels.push(`首字窗口下限（${config.proxyFirstByteWindowFloorSec}s -> ${normalizedFloor}s）`);
      }
      config.proxyFirstByteWindowFloorSec = normalizedFloor;
      await upsertSetting('proxy_first_byte_window_floor_sec', normalizedFloor);
    }

    if (body.proxyRouteProbeRate !== undefined) {
      const nextProxyRouteProbeRate = Number(body.proxyRouteProbeRate);
      if (!Number.isFinite(nextProxyRouteProbeRate) || nextProxyRouteProbeRate < 0 || nextProxyRouteProbeRate > 1) {
        return reply.code(400).send({ success: false, message: '探测率必须是 0 到 1 之间的数字' });
      }
      const normalized = Math.min(1, Math.max(0, nextProxyRouteProbeRate));
      if (Math.abs(normalized - config.proxyRouteProbeRate) > 1e-9) {
        changedLabels.push(`路由探测率（${config.proxyRouteProbeRate} -> ${normalized}）`);
      }
      config.proxyRouteProbeRate = normalized;
      await upsertSetting('proxy_route_probe_rate', normalized);
    }

    if (body.proxyConcurrencySpreadEnabled !== undefined) {
      const nextValue = body.proxyConcurrencySpreadEnabled === true;
      if (nextValue !== config.proxyConcurrencySpreadEnabled) {
        changedLabels.push(
          `并发分散路由（${config.proxyConcurrencySpreadEnabled ? '开' : '关'} -> ${nextValue ? '开' : '关'}）`,
        );
      }
      config.proxyConcurrencySpreadEnabled = nextValue;
      await upsertSetting('proxy_concurrency_spread_enabled', nextValue);
    }

    if (body.routeProbabilityFloor !== undefined) {
      const nextFloor = Number(body.routeProbabilityFloor);
      if (!Number.isFinite(nextFloor) || nextFloor < 0.03 || nextFloor > 0.15) {
        return reply.code(400).send({ success: false, message: '概率保底下限必须是 0.03 到 0.15 之间的数字' });
      }
      const normalized = Math.min(0.15, Math.max(0.03, nextFloor));
      if (Math.abs(normalized - (config.routeProbabilityFloor ?? 0.05)) > 1e-9) {
        changedLabels.push(`概率保底下限（${config.routeProbabilityFloor ?? 0.05} -> ${normalized}）`);
      }
      config.routeProbabilityFloor = normalized;
      await upsertSetting('route_probability_floor', normalized);
    }

    if (body.routeQuotaExhaustionExclude !== undefined) {
      const nextValue = body.routeQuotaExhaustionExclude === true;
      if (nextValue !== (config.routeQuotaExhaustionExclude !== false)) {
        changedLabels.push(`quota 超限排除（${config.routeQuotaExhaustionExclude !== false ? '开' : '关'} -> ${nextValue ? '开' : '关'}）`);
      }
      config.routeQuotaExhaustionExclude = nextValue;
      await upsertSetting('route_quota_exhaustion_exclude', nextValue);
    }

    if (body.tokenRouterFailureCooldownMaxSec !== undefined) {
      const normalized = normalizeTokenRouterFailureCooldownMaxSec(body.tokenRouterFailureCooldownMaxSec);
      if (normalized == null) {
        return reply.code(400).send({ success: false, message: '路由失败冷却上限必须是大于 0 的数字（秒）' });
      }
      if (normalized !== config.tokenRouterFailureCooldownMaxSec) {
        changedLabels.push(`路由失败冷却上限（${config.tokenRouterFailureCooldownMaxSec}s -> ${normalized}s）`);
      }
      config.tokenRouterFailureCooldownMaxSec = normalized;
      await upsertSetting('token_router_failure_cooldown_max_sec', normalized);
    }

    if (pendingPayloadRules !== undefined) {
      config.payloadRules = pendingPayloadRules;
      await upsertSetting('payload_rules', pendingPayloadRules);
    }

    if (pendingRedaction !== undefined) {
      config.redaction = pendingRedaction;
      await upsertSetting('redaction_settings', pendingRedaction);
    }

    if (changedLabels.length > 0) {
      let eventType: 'checkin' | 'balance' | 'proxy' | 'status' | 'token' = 'status';
      if (changedLabels.length === 1) {
        if (changedLabels[0].startsWith('签到 Cron')) eventType = 'checkin';
        else if (changedLabels[0].startsWith('余额刷新 Cron')) eventType = 'balance';
        else if (changedLabels[0] === '代理访问 Token') eventType = 'proxy';
      }
      appendSettingsEvent({
        type: eventType,
        title: '运行时设置已更新',
        message: `已更新：${changedLabels.join('、')}`,
      });
    }

    return {
      success: true,
      message: '运行时设置已更新',
      ...await getRuntimeSettingsResponse(currentRequestIp, isTunnelAdminRequest(request)),
    };
  });

  app.post('/api/settings/notify/test', async (_, reply) => {
    try {
      const result = await sendNotification(
        '测试通知',
        '您好，这是一条来自系统设置的连通性测试通知，您的通知相关配置目前工作正常！',
        'info',
        {
          bypassThrottle: true,
          requireChannel: true,
          throwOnFailure: true,
        },
      );
      return {
        success: true,
        message: `测试通知已发送（成功 ${result.succeeded}/${result.attempted}）`,
      };
    } catch (err) {
      const errMessage = err instanceof Error ? err.message : String(err);
      return reply.code(400).send({
        success: false,
        message: errMessage || '测试通知发送失败',
      });
    }
  });

  registerSettingsMaintenanceRoutes(app);
  registerSettingsDatabaseRoutes(app);
  registerSettingsBackupRoutes(app, { applyImportedSetting: applyImportedSettingToRuntime });
  registerSettingsRedactionRoutes(app);
}
