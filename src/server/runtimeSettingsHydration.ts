import {
  config,
  normalizeTokenRouterFailureCooldownMaxSec,
} from './config.js';
import { normalizePayloadRulesConfig } from './services/payloadRules.js';
import { normalizeRedactionSettings } from './services/redactionSettings.js';
import { normalizeRouteRoutingStrategy } from './services/routeRoutingStrategy.js';
import { normalizeLogCleanupRetentionDays } from './shared/logCleanupRetentionDays.js';

export function parseSettingFromMap<T>(settingsMap: Map<string, string>, key: string): T | undefined {
  const raw = settingsMap.get(key);
  if (typeof raw !== 'string' || !raw) return undefined;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return undefined;
  }
}

function toStringList(value: unknown): string[] {
  if (Array.isArray(value)) {
    return value
      .map((item) => (typeof item === 'string' ? item.trim() : ''))
      .filter((item) => item.length > 0);
  }
  if (typeof value === 'string') {
    try {
      const parsed = JSON.parse(value);
      if (Array.isArray(parsed)) {
        return toStringList(parsed);
      }
    } catch {
      // Fall back to comma splitting for legacy plain-string lists.
    }
    return value
      .split(',')
      .map((item) => item.trim())
      .filter((item) => item.length > 0);
  }
  return [];
}

export function applyRuntimeSettings(settingsMap: Map<string, string>) {
  const authToken = parseSettingFromMap<string>(settingsMap, 'auth_token');
  if (typeof authToken === 'string' && authToken) config.authToken = authToken;

  const codexUpstreamWebsocketEnabled = parseSettingFromMap<boolean>(settingsMap, 'codex_upstream_websocket_enabled');
  if (typeof codexUpstreamWebsocketEnabled === 'boolean') {
    config.codexUpstreamWebsocketEnabled = codexUpstreamWebsocketEnabled;
  }

  const streamIncludeUsageEnabled = parseSettingFromMap<boolean>(settingsMap, 'stream_include_usage_enabled');
  if (typeof streamIncludeUsageEnabled === 'boolean') {
    config.streamIncludeUsageEnabled = streamIncludeUsageEnabled;
  }

  const contextAwareRouting = parseSettingFromMap<string>(settingsMap, 'context_aware_routing');
  if (contextAwareRouting === 'off' || contextAwareRouting === 'exclude_known' || contextAwareRouting === 'strict') {
    config.contextAwareRouting = contextAwareRouting;
  }

  const contextRoutingMarginPct = parseSettingFromMap<number>(settingsMap, 'context_routing_margin_pct');
  if (typeof contextRoutingMarginPct === 'number' && Number.isFinite(contextRoutingMarginPct) && contextRoutingMarginPct >= 0) {
    config.contextRoutingMarginPct = Math.min(50, contextRoutingMarginPct);
  }

  const contextRoutingDefaultOutputTokens = parseSettingFromMap<number>(settingsMap, 'context_routing_default_output_tokens');
  if (typeof contextRoutingDefaultOutputTokens === 'number' && Number.isFinite(contextRoutingDefaultOutputTokens) && contextRoutingDefaultOutputTokens >= 0) {
    config.contextRoutingDefaultOutputTokens = Math.trunc(contextRoutingDefaultOutputTokens);
  }

  const responsesCompactFallbackToResponsesEnabled = parseSettingFromMap<boolean>(settingsMap, 'responses_compact_fallback_to_responses_enabled');
  if (typeof responsesCompactFallbackToResponsesEnabled === 'boolean') {
    config.responsesCompactFallbackToResponsesEnabled = responsesCompactFallbackToResponsesEnabled;
  }

  const disableCrossProtocolFallback = parseSettingFromMap<boolean>(settingsMap, 'disable_cross_protocol_fallback');
  if (typeof disableCrossProtocolFallback === 'boolean') {
    config.disableCrossProtocolFallback = disableCrossProtocolFallback;
  }

  const proxyErrorKeywords = parseSettingFromMap<string[] | string>(settingsMap, 'proxy_error_keywords');
  if (proxyErrorKeywords !== undefined) {
    config.proxyErrorKeywords = toStringList(proxyErrorKeywords);
  }

  const proxyEmptyContentFailEnabled = parseSettingFromMap<boolean>(settingsMap, 'proxy_empty_content_fail_enabled');
  if (typeof proxyEmptyContentFailEnabled === 'boolean') {
    config.proxyEmptyContentFailEnabled = proxyEmptyContentFailEnabled;
  }




  const codexHeaderDefaults = parseSettingFromMap<unknown>(settingsMap, 'codex_header_defaults');
  if (codexHeaderDefaults && typeof codexHeaderDefaults === 'object') {
    const next = codexHeaderDefaults as Record<string, unknown>;
    config.codexHeaderDefaults = {
      userAgent: typeof next.userAgent === 'string'
        ? next.userAgent.trim()
        : (typeof next['user-agent'] === 'string' ? next['user-agent'].trim() : config.codexHeaderDefaults.userAgent),
      betaFeatures: typeof next.betaFeatures === 'string'
        ? next.betaFeatures.trim()
        : (typeof next['beta-features'] === 'string' ? next['beta-features'].trim() : config.codexHeaderDefaults.betaFeatures),
    };
  }

  if (settingsMap.has('payload_rules')) {
    config.payloadRules = normalizePayloadRulesConfig(parseSettingFromMap<unknown>(settingsMap, 'payload_rules'));
  }

  if (settingsMap.has('redaction_settings')) {
    try {
      config.redaction = normalizeRedactionSettings(parseSettingFromMap<unknown>(settingsMap, 'redaction_settings'));
    } catch {
      // a row written by hand that no longer validates keeps masking off
    }
  }

  const checkinCron = parseSettingFromMap<string>(settingsMap, 'checkin_cron');
  if (typeof checkinCron === 'string' && checkinCron) config.checkinCron = checkinCron;

  const checkinScheduleMode = parseSettingFromMap<string>(settingsMap, 'checkin_schedule_mode');
  if (checkinScheduleMode === 'cron' || checkinScheduleMode === 'interval') {
    config.checkinScheduleMode = checkinScheduleMode;
  }

  const checkinIntervalHours = parseSettingFromMap<number>(settingsMap, 'checkin_interval_hours');
  if (typeof checkinIntervalHours === 'number' && Number.isFinite(checkinIntervalHours) && checkinIntervalHours >= 1 && checkinIntervalHours <= 24) {
    config.checkinIntervalHours = Math.trunc(checkinIntervalHours);
  }

  const balanceRefreshCron = parseSettingFromMap<string>(settingsMap, 'balance_refresh_cron');
  if (typeof balanceRefreshCron === 'string' && balanceRefreshCron) config.balanceRefreshCron = balanceRefreshCron;

  const logCleanupCron = parseSettingFromMap<string>(settingsMap, 'log_cleanup_cron');
  if (typeof logCleanupCron === 'string' && logCleanupCron) config.logCleanupCron = logCleanupCron;

  const logCleanupUsageLogsEnabled = parseSettingFromMap<boolean>(settingsMap, 'log_cleanup_usage_logs_enabled');
  if (typeof logCleanupUsageLogsEnabled === 'boolean') {
    config.logCleanupUsageLogsEnabled = logCleanupUsageLogsEnabled;
  }

  const logCleanupProgramLogsEnabled = parseSettingFromMap<boolean>(settingsMap, 'log_cleanup_program_logs_enabled');
  if (typeof logCleanupProgramLogsEnabled === 'boolean') {
    config.logCleanupProgramLogsEnabled = logCleanupProgramLogsEnabled;
  }

  const logCleanupRetentionDays = parseSettingFromMap<number>(settingsMap, 'log_cleanup_retention_days');
  if (typeof logCleanupRetentionDays === 'number' && Number.isFinite(logCleanupRetentionDays) && logCleanupRetentionDays >= 1) {
    config.logCleanupRetentionDays = normalizeLogCleanupRetentionDays(logCleanupRetentionDays);
  }

  const proxySessionChannelConcurrencyLimit = parseSettingFromMap<number>(settingsMap, 'proxy_session_channel_concurrency_limit');
  if (
    typeof proxySessionChannelConcurrencyLimit === 'number'
    && Number.isFinite(proxySessionChannelConcurrencyLimit)
    && proxySessionChannelConcurrencyLimit >= 0
  ) {
    config.proxySessionChannelConcurrencyLimit = Math.trunc(proxySessionChannelConcurrencyLimit);
  }

  const proxySessionChannelQueueWaitMs = parseSettingFromMap<number>(settingsMap, 'proxy_session_channel_queue_wait_ms');
  if (
    typeof proxySessionChannelQueueWaitMs === 'number'
    && Number.isFinite(proxySessionChannelQueueWaitMs)
    && proxySessionChannelQueueWaitMs >= 0
  ) {
    config.proxySessionChannelQueueWaitMs = Math.trunc(proxySessionChannelQueueWaitMs);
  }

  const proxyDebugTraceEnabled = parseSettingFromMap<boolean>(settingsMap, 'proxy_debug_trace_enabled');
  if (typeof proxyDebugTraceEnabled === 'boolean') {
    config.proxyDebugTraceEnabled = proxyDebugTraceEnabled;
  }

  const proxyDebugCaptureHeaders = parseSettingFromMap<boolean>(settingsMap, 'proxy_debug_capture_headers');
  if (typeof proxyDebugCaptureHeaders === 'boolean') {
    config.proxyDebugCaptureHeaders = proxyDebugCaptureHeaders;
  }

  const proxyDebugCaptureBodies = parseSettingFromMap<boolean>(settingsMap, 'proxy_debug_capture_bodies');
  if (typeof proxyDebugCaptureBodies === 'boolean') {
    config.proxyDebugCaptureBodies = proxyDebugCaptureBodies;
  }

  const proxyDebugCaptureStreamChunks = parseSettingFromMap<boolean>(settingsMap, 'proxy_debug_capture_stream_chunks');
  if (typeof proxyDebugCaptureStreamChunks === 'boolean') {
    config.proxyDebugCaptureStreamChunks = proxyDebugCaptureStreamChunks;
  }

  const proxyDebugTargetSessionId = parseSettingFromMap<string>(settingsMap, 'proxy_debug_target_session_id');
  if (typeof proxyDebugTargetSessionId === 'string') {
    config.proxyDebugTargetSessionId = proxyDebugTargetSessionId.trim();
  }

  const proxyDebugTargetClientKind = parseSettingFromMap<string>(settingsMap, 'proxy_debug_target_client_kind');
  if (typeof proxyDebugTargetClientKind === 'string') {
    config.proxyDebugTargetClientKind = proxyDebugTargetClientKind.trim();
  }

  const proxyDebugTargetModel = parseSettingFromMap<string>(settingsMap, 'proxy_debug_target_model');
  if (typeof proxyDebugTargetModel === 'string') {
    config.proxyDebugTargetModel = proxyDebugTargetModel.trim();
  }

  const proxyDebugRetentionHours = parseSettingFromMap<number>(settingsMap, 'proxy_debug_retention_hours');
  if (typeof proxyDebugRetentionHours === 'number' && Number.isFinite(proxyDebugRetentionHours) && proxyDebugRetentionHours >= 1) {
    config.proxyDebugRetentionHours = Math.trunc(proxyDebugRetentionHours);
  }

  const proxyDebugMaxBodyBytes = parseSettingFromMap<number>(settingsMap, 'proxy_debug_max_body_bytes');
  if (typeof proxyDebugMaxBodyBytes === 'number' && Number.isFinite(proxyDebugMaxBodyBytes) && proxyDebugMaxBodyBytes >= 1024) {
    config.proxyDebugMaxBodyBytes = Math.trunc(proxyDebugMaxBodyBytes);
  }

  const routingWeights = parseSettingFromMap<Partial<typeof config.routingWeights>>(settingsMap, 'routing_weights');
  if (routingWeights && typeof routingWeights === 'object') {
    config.routingWeights = {
      ...config.routingWeights,
      ...routingWeights,
    };
  }

  const routingFallbackUnitCost = parseSettingFromMap<number>(settingsMap, 'routing_fallback_unit_cost');
  if (typeof routingFallbackUnitCost === 'number' && Number.isFinite(routingFallbackUnitCost) && routingFallbackUnitCost > 0) {
    config.routingFallbackUnitCost = Math.max(1e-6, routingFallbackUnitCost);
  }

  const defaultRoutingStrategy = parseSettingFromMap<string>(settingsMap, 'default_routing_strategy');
  if (typeof defaultRoutingStrategy === 'string') {
    config.defaultRoutingStrategy = normalizeRouteRoutingStrategy(defaultRoutingStrategy);
  }

  const proxyFirstByteTimeoutSec = parseSettingFromMap<number>(settingsMap, 'proxy_first_byte_timeout_sec');
  if (typeof proxyFirstByteTimeoutSec === 'number' && Number.isFinite(proxyFirstByteTimeoutSec) && proxyFirstByteTimeoutSec >= 0) {
    config.proxyFirstByteTimeoutSec = Math.max(0, Math.trunc(proxyFirstByteTimeoutSec));
  }

  const proxyFirstByteWindowFloorSec = parseSettingFromMap<number>(settingsMap, 'proxy_first_byte_window_floor_sec');
  if (typeof proxyFirstByteWindowFloorSec === 'number' && Number.isFinite(proxyFirstByteWindowFloorSec) && proxyFirstByteWindowFloorSec >= 0) {
    config.proxyFirstByteWindowFloorSec = Math.max(0, Math.trunc(proxyFirstByteWindowFloorSec));
  }

  const proxyRouteProbeRate = parseSettingFromMap<number>(settingsMap, 'proxy_route_probe_rate');
  if (typeof proxyRouteProbeRate === 'number' && Number.isFinite(proxyRouteProbeRate) && proxyRouteProbeRate >= 0 && proxyRouteProbeRate <= 1) {
    config.proxyRouteProbeRate = Math.min(1, Math.max(0, proxyRouteProbeRate));
  }

  const proxyConcurrencySpreadEnabled = parseSettingFromMap<boolean>(settingsMap, 'proxy_concurrency_spread_enabled');
  if (typeof proxyConcurrencySpreadEnabled === 'boolean') {
    config.proxyConcurrencySpreadEnabled = proxyConcurrencySpreadEnabled;
  }

  const tokenRouterFailureCooldownMaxSec = parseSettingFromMap<number>(settingsMap, 'token_router_failure_cooldown_max_sec');
  const normalizedFailureCooldownMaxSec = normalizeTokenRouterFailureCooldownMaxSec(tokenRouterFailureCooldownMaxSec);
  if (normalizedFailureCooldownMaxSec != null) {
    config.tokenRouterFailureCooldownMaxSec = normalizedFailureCooldownMaxSec;
  }

  const webhookUrl = parseSettingFromMap<string>(settingsMap, 'webhook_url');
  if (typeof webhookUrl === 'string') config.webhookUrl = webhookUrl;

  const webhookSecret = parseSettingFromMap<string>(settingsMap, 'webhook_secret');
  if (typeof webhookSecret === 'string') config.webhookSecret = webhookSecret;

  const webhookEnabled = parseSettingFromMap<boolean>(settingsMap, 'webhook_enabled');
  if (typeof webhookEnabled === 'boolean') config.webhookEnabled = webhookEnabled;

  const notifyChannelsRaw = parseSettingFromMap<unknown>(settingsMap, 'notify_channels');
  // The stored value is already decoded here; a string form is accepted too so
  // an env-seeded JSON string hydrates the same way.
  let notifyChannelsList: unknown = notifyChannelsRaw;
  if (typeof notifyChannelsRaw === 'string' && notifyChannelsRaw.trim()) {
    try { notifyChannelsList = JSON.parse(notifyChannelsRaw) as unknown; } catch { notifyChannelsList = null; }
  }
  if (notifyChannelsList !== null && notifyChannelsList !== undefined) {
    if (Array.isArray(notifyChannelsList)) {
      config.notifyChannels = notifyChannelsList.filter(
        (c): c is { id: string; url: string; secret: string; enabled: boolean; label?: string; kind?: 'dingtalk' | 'feishu' | 'wecom' | 'custom' } =>
          typeof c === 'object' && c !== null
          && typeof (c as { id?: unknown }).id === 'string'
          && typeof (c as { url?: unknown }).url === 'string',
      );
    }
  } else if (String(config.webhookUrl || '').trim()) {
    // Legacy single-webhook configuration becomes the first channel.
    config.notifyChannels = [{
      id: 'legacy-webhook',
      url: String(config.webhookUrl).trim(),
      secret: String(config.webhookSecret || '').trim(),
      enabled: config.webhookEnabled !== false,
    }];
  }

  const serverChanEnabled = parseSettingFromMap<boolean>(settingsMap, 'serverchan_enabled');
  if (typeof serverChanEnabled === 'boolean') config.serverChanEnabled = serverChanEnabled;

  const serverChanKey = parseSettingFromMap<string>(settingsMap, 'serverchan_key');
  if (typeof serverChanKey === 'string') config.serverChanKey = serverChanKey;

  const telegramEnabled = parseSettingFromMap<boolean>(settingsMap, 'telegram_enabled');
  if (typeof telegramEnabled === 'boolean') config.telegramEnabled = telegramEnabled;

  const telegramApiBaseUrl = parseSettingFromMap<string>(settingsMap, 'telegram_api_base_url');
  if (typeof telegramApiBaseUrl === 'string' && telegramApiBaseUrl.trim()) {
    config.telegramApiBaseUrl = telegramApiBaseUrl.trim().replace(/\/+$/, '');
  }

  const telegramBotToken = parseSettingFromMap<string>(settingsMap, 'telegram_bot_token');
  if (typeof telegramBotToken === 'string') config.telegramBotToken = telegramBotToken;

  const telegramChatId = parseSettingFromMap<string>(settingsMap, 'telegram_chat_id');
  if (typeof telegramChatId === 'string') config.telegramChatId = telegramChatId;


  const telegramMessageThreadId = parseSettingFromMap<string>(settingsMap, 'telegram_message_thread_id');
  if (typeof telegramMessageThreadId === 'string') config.telegramMessageThreadId = telegramMessageThreadId;

  const smtpEnabled = parseSettingFromMap<boolean>(settingsMap, 'smtp_enabled');
  if (typeof smtpEnabled === 'boolean') config.smtpEnabled = smtpEnabled;

  const smtpHost = parseSettingFromMap<string>(settingsMap, 'smtp_host');
  if (typeof smtpHost === 'string') config.smtpHost = smtpHost;

  const smtpPort = parseSettingFromMap<number>(settingsMap, 'smtp_port');
  if (typeof smtpPort === 'number' && Number.isFinite(smtpPort) && smtpPort > 0) {
    config.smtpPort = Math.trunc(smtpPort);
  }

  const smtpSecure = parseSettingFromMap<boolean>(settingsMap, 'smtp_secure');
  if (typeof smtpSecure === 'boolean') config.smtpSecure = smtpSecure;

  const smtpUser = parseSettingFromMap<string>(settingsMap, 'smtp_user');
  if (typeof smtpUser === 'string') config.smtpUser = smtpUser;

  const smtpPass = parseSettingFromMap<string>(settingsMap, 'smtp_pass');
  if (typeof smtpPass === 'string') config.smtpPass = smtpPass;

  const smtpFrom = parseSettingFromMap<string>(settingsMap, 'smtp_from');
  if (typeof smtpFrom === 'string') config.smtpFrom = smtpFrom;

  const smtpTo = parseSettingFromMap<string>(settingsMap, 'smtp_to');
  if (typeof smtpTo === 'string') config.smtpTo = smtpTo;

  const notifyCooldownSec = parseSettingFromMap<number>(settingsMap, 'notify_cooldown_sec');
  if (typeof notifyCooldownSec === 'number' && Number.isFinite(notifyCooldownSec) && notifyCooldownSec >= 0) {
    config.notifyCooldownSec = Math.trunc(notifyCooldownSec);
  }

  const adminIpAllowlist = parseSettingFromMap<string[] | string>(settingsMap, 'admin_ip_allowlist');
  if (adminIpAllowlist !== undefined) {
    config.adminIpAllowlist = toStringList(adminIpAllowlist);
  }

  const tunnelDashboardAccess = parseSettingFromMap<boolean>(settingsMap, 'tunnel_dashboard_access');
  if (typeof tunnelDashboardAccess === 'boolean') {
    config.tunnelDashboardAccess = tunnelDashboardAccess;
  }

  const tunnelEnabled = parseSettingFromMap<boolean>(settingsMap, 'tunnel_enabled');
  if (typeof tunnelEnabled === 'boolean') {
    config.tunnelEnabled = tunnelEnabled;
  }

}
