import Fastify from 'fastify';
import cors from '@fastify/cors';
import compress from '@fastify/compress';
import fastifyStatic from '@fastify/static';
import { isSpaShellFallbackCandidate } from './webSpaFallback.js';
import { createNotFoundHandler } from './notFoundHandler.js';
import {
  ROUTE_SCOPE_DEPENDENCIES,
  resolveRequestRouteScope,
  resolveRequestUrlPath,
} from './routeScope.js';
import { ensureEmptyBodyContentTypeParser } from './emptyBodyContentTypeParser.js';
import { registerCompressedRequestBodySupport } from './services/requestBodyCompression.js';
import { registerChunkedBodyUploadRoutes } from './services/requestBodyChunkedUpload.js';
import {
  assertProductionSecurity,
  buildFastifyOptions,
  config,
} from './config.js';
import { authMiddleware } from './middleware/auth.js';
import { sitesRoutes } from './routes/api/sites.js';
import { accountsRoutes } from './routes/api/accounts.js';
import { checkinRoutes } from './routes/api/checkin.js';
import { tokensRoutes } from './routes/api/tokens.js';
import { statsRoutes } from './routes/api/stats.js';
import { authRoutes } from './routes/api/auth.js';
import { settingsRoutes } from './routes/api/settings.js';
import { accountTokensRoutes } from './routes/api/accountTokens.js';
import { searchRoutes } from './routes/api/search.js';
import { eventsRoutes } from './routes/api/events.js';
import { taskRoutes } from './routes/api/tasks.js';
import { testRoutes } from './routes/api/test.js';

import { downstreamApiKeysRoutes } from './routes/api/downstreamApiKeys.js';
import { peerRoutes } from './routes/api/peer.js';
import { siteAnnouncementsRoutes } from './routes/api/siteAnnouncements.js';
import { updateCenterRoutes } from './routes/api/updateCenter.js';
import { registerProbeLogsRoutes } from './routes/api/probeLogs.js';
import { redactionRoutes } from './routes/api/redaction.js';
import { proxyRoutes } from './routes/proxy/router.js';
import { startScheduler, stopScheduler } from './services/checkinScheduler.js';
import * as routeRefreshWorkflow from './services/routeRefreshWorkflow.js';
import { startProxyFileRetentionService, stopProxyFileRetentionService } from './services/proxyFileRetentionService.js';
import { encryptLegacyProxyVideoTaskTokens } from './services/proxyVideoTaskStore.js';
import { encryptLegacyCredentials } from './services/credentialEncryptionMigration.js';
import { setLegacyProxyLogRetentionFallbackEnabled, stopProxyLogRetentionService } from './services/proxyLogRetentionService.js';
import { buildStartupSummaryLines } from './services/startupInfo.js';
import { repairStoredCreatedAtValues } from './services/storedTimestampRepairService.js';
import { migrateSiteApiKeysToAccounts } from './services/siteApiKeyMigrationService.js';
import { migrateDownstreamKeyExclusionsToAllowLists } from './services/downstreamApiKeyAllowListMigration.js';
import { stopDispatcherCacheSweep } from './services/siteProxy.js';

function installProcessCrashHandlers(): void {
  const crashLog = (kind: string, error: unknown) => {
    const detail = error instanceof Error
      ? `${error.name}: ${error.message}\n${error.stack || ''}`
      : String(error);
    console.error(`[process] unhandled ${kind}:\n${detail}`);
  };

  // An unhandled rejection is not necessarily fatal: log it so the failure is
  // visible in the journal instead of being silently dropped by the runtime.
  process.on('unhandledRejection', (reason) => {
    crashLog('rejection', reason);
  });

  // An uncaught exception leaves the process in an undefined state. Log it and
  // exit with a non-zero code so systemd/docker restarts the unit instead of
  // serving traffic with a corrupted internal state.
  process.on('uncaughtException', (error) => {
    crashLog('exception', error);
    process.exit(1);
  });
}

installProcessCrashHandlers();
import { ensureDefaultSitesSeeded } from './services/defaultSiteSeedService.js';
import { startSiteAnnouncementPolling, stopSiteAnnouncementPolling } from './services/siteAnnouncementPollingService.js';
import {
  startChannelProbeScheduler,
  stopChannelProbeScheduler,
} from './services/channelRecoveryProbeService.js';
import {
  startSub2ApiManagedRefreshScheduler,
  stopSub2ApiManagedRefreshScheduler,
} from './services/sub2apiRefreshScheduler.js';
import { startUpdateCenterPolling, stopUpdateCenterPolling } from './services/updateCenterPollingService.js';
import { finalizeOtaOnBoot } from './services/updateCenterOtaService.js';
import {
  startAdminSnapshotWarmScheduler,
  stopAdminSnapshotWarmScheduler,
} from './services/adminSnapshotWarmService.js';
import {
  startUsageAggregationProjectorScheduler,
  stopUsageAggregationProjectorScheduler,
} from './services/usageAggregationService.js';
import { reloadBackupWebdavScheduler, stopBackupWebdavScheduler } from './services/backupService.js';
import {
  startRouteDecisionRefreshScheduler,
  stopRouteDecisionRefreshScheduler,
} from './services/routeDecisionRefreshScheduler.js';
import { fanoutSiteWideDisabledModels } from './services/siteDisabledModels.js';
import { migrateLegacyNotifyChannels } from './services/notifyService.js';
import {
  ensureProxyChannelAffinityLoaded,
} from './services/proxyChannelCoordinator.js';
import { ensureRuntimeDatabaseReady } from './runtimeDatabaseBootstrap.js';
import { registerDesktopRoutes } from './desktop.js';
import { tunnelRoutes } from './routes/api/tunnel.js';
import {
  isLikelyTunnelRequest,
  isTunnelApiPath,
  isTunnelBrandAssetPath,
  isTunnelDashboardPath,
  restoreCloudflareTunnelFromSettings,
} from './services/cloudflareTunnelService.js';
import { existsSync } from 'fs';
import { fileURLToPath } from 'url';
import { dirname, normalize, resolve, sep } from 'path';
import {
  applyRuntimeSettings,
  parseSettingFromMap,
} from './runtimeSettingsHydration.js';
import { normalizeLogCleanupRetentionDays } from './shared/logCleanupRetentionDays.js';
import {
  db,
  ensureProxyFileCompatibilityColumns,
  ensureProxyLogClientColumns,
  ensureProxyLogDownstreamApiKeyIdColumn,
  ensureProxyLogBillingDetailsColumn,
  ensureProxyLogCacheTokensColumns,
  ensureProxyLogReasoningEffortColumn,
  ensureProxyLogResponseModelColumn,
  ensureProxyLogStreamTimingColumns,
  ensureRouteGroupingCompatibilityColumns,
  ensureSiteCompatibilityColumns,
  pingRuntimeDatabase,
  runtimeDbDialect,
  schema,
  switchRuntimeDatabase,
  type RuntimeDbDialect,
} from './db/index.js';
import { installBoundedPlatformDispatcher } from './services/platforms/platformHttpDispatcher.js';

// Bound upstream connection lifetime before any request path runs (see platformHttpDispatcher).
installBoundedPlatformDispatcher();

function toSettingsMap(rows: Array<{ key: string; value: string }>) {
  return new Map(rows.map((row) => [row.key, row.value]));
}

function normalizeSavedDbType(value: unknown): RuntimeDbDialect | null {
  if (typeof value !== 'string') return null;
  const normalized = value.trim().toLowerCase();
  if (normalized === 'sqlite') return 'sqlite';
  if (normalized === 'mysql') return 'mysql';
  if (normalized === 'postgres' || normalized === 'postgresql') return 'postgres';
  return null;
}

function validateSavedDbUrl(dialect: RuntimeDbDialect, value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const normalized = value.trim();
  if (!normalized) return null;
  if (dialect === 'sqlite') return normalized;
  if (dialect === 'mysql' && normalized.startsWith('mysql://')) return normalized;
  if (dialect === 'postgres' && (normalized.startsWith('postgres://') || normalized.startsWith('postgresql://'))) return normalized;
  return null;
}

function extractSavedRuntimeDatabaseConfig(settingsMap: Map<string, string>): { dialect: RuntimeDbDialect; dbUrl: string; ssl: boolean } | null {
  const rawType = parseSettingFromMap<unknown>(settingsMap, 'db_type');
  const rawUrl = parseSettingFromMap<unknown>(settingsMap, 'db_url');
  const rawSsl = parseSettingFromMap<boolean>(settingsMap, 'db_ssl');
  const dialect = normalizeSavedDbType(rawType);
  if (!dialect) return null;
  const dbUrl = validateSavedDbUrl(dialect, rawUrl);
  if (!dbUrl) return null;
  return {
    dialect,
    dbUrl,
    ssl: typeof rawSsl === 'boolean' ? rawSsl : false,
  };
}

const LOG_CLEANUP_SETTING_KEYS = [
  'log_cleanup_cron',
  'log_cleanup_usage_logs_enabled',
  'log_cleanup_program_logs_enabled',
  'log_cleanup_retention_days',
] as const;

function hasExplicitLogCleanupSettings(settingsMap: Map<string, string>): boolean {
  return LOG_CLEANUP_SETTING_KEYS.some((key) => settingsMap.has(key));
}

// Ensure the current runtime database is bootstrapped before reading settings.
await ensureRuntimeDatabaseReady({
  dialect: runtimeDbDialect,
  connectionString: config.dbUrl,
  ssl: config.dbSsl,
});

// Load runtime config overrides from settings
try {
  const initialRows = await db.select().from(schema.settings).all();
  const initialMap = toSettingsMap(initialRows);
  const savedDbConfig = extractSavedRuntimeDatabaseConfig(initialMap);
  const activeDbUrl = (config.dbUrl || '').trim();
  const originalRuntimeConfig = {
    dialect: runtimeDbDialect,
    dbUrl: activeDbUrl,
    ssl: config.dbSsl,
  };
  if (savedDbConfig && (savedDbConfig.dialect !== runtimeDbDialect || savedDbConfig.dbUrl !== activeDbUrl || savedDbConfig.ssl !== config.dbSsl)) {
    try {
      await switchRuntimeDatabase(savedDbConfig.dialect, savedDbConfig.dbUrl, savedDbConfig.ssl);
      console.log(`Loaded runtime DB config from settings: ${savedDbConfig.dialect}`);
    } catch (error) {
      const currentDbUrl = (config.dbUrl || '').trim();
      const switchedAway = runtimeDbDialect !== originalRuntimeConfig.dialect
        || currentDbUrl !== originalRuntimeConfig.dbUrl
        || config.dbSsl !== originalRuntimeConfig.ssl;
      if (switchedAway) {
        await switchRuntimeDatabase(
          originalRuntimeConfig.dialect,
          originalRuntimeConfig.dbUrl,
          originalRuntimeConfig.ssl,
        );
      }
      console.warn(`Failed to switch runtime DB from settings: ${(error as Error)?.message || 'unknown error'}`);
    }
  }

  await ensureSiteCompatibilityColumns();
  // Disabled models are keyed per account: legacy site-wide rows (account_id
  // NULL) are fanned out to every key of their site, then removed. Idempotent.
  await fanoutSiteWideDisabledModels();
  await migrateLegacyNotifyChannels();
  await ensureRouteGroupingCompatibilityColumns();
  await ensureProxyFileCompatibilityColumns();
  await ensureProxyLogStreamTimingColumns();
  await ensureProxyLogClientColumns();
  await ensureProxyLogDownstreamApiKeyIdColumn();
  const finalRows = await db.select().from(schema.settings).all();
  const finalMap = toSettingsMap(finalRows);
  applyRuntimeSettings(finalMap);
  config.logCleanupConfigured = hasExplicitLogCleanupSettings(finalMap);
  if (!config.logCleanupConfigured && config.proxyLogRetentionDays > 0) {
    config.logCleanupUsageLogsEnabled = true;
    config.logCleanupProgramLogsEnabled = false;
    config.logCleanupRetentionDays = normalizeLogCleanupRetentionDays(config.proxyLogRetentionDays);
  }
  await ensureProxyLogBillingDetailsColumn();
  await ensureProxyLogCacheTokensColumns();
  await ensureProxyLogReasoningEffortColumn();
  await ensureProxyLogResponseModelColumn();
  await repairStoredCreatedAtValues();
  await migrateSiteApiKeysToAccounts();
  // Downstream keys used to store site/credential *exclusions*; they now store
  // allow-lists (empty = no restriction). Legacy rows are converted once, then
  // the legacy columns are cleared. Data-driven so a restored old backup is
  // converted on the next boot instead of staying on the old semantics.
  await migrateDownstreamKeyExclusionsToAllowLists();
  await ensureDefaultSitesSeeded();
  await routeRefreshWorkflow.rebuildRoutesOnly();

  await ensureProxyChannelAffinityLoaded();

  console.log('Loaded runtime settings overrides');
} catch (error) {
  console.warn(`Failed to load runtime settings overrides: ${(error as Error)?.message || 'unknown error'}`);
}


assertProductionSecurity(config);

const app = Fastify(buildFastifyOptions(config));

// Body-less POSTs pick up an edge-stamped media type on the way in (Cloudflare
// sends application/octet-stream), which Fastify would reject with 415 before any
// handler runs. Install this before the routes so tunnel traffic behaves like
// localhost: see emptyBodyContentTypeParser.ts.
ensureEmptyBodyContentTypeParser(app);

// Cascade hops may send the prompt gzipped when this instance advertised it
// (see services/requestBodyCompression.ts). Inert for plain-JSON clients.
registerCompressedRequestBodySupport(app);

// Cascade hops may also split that compressed prompt into parallel parts when
// this instance advertised it (see services/requestBodyChunkedUpload.ts).
registerChunkedBodyUploadRoutes(app);

await app.register(cors, {
  // Explicit allowlist from CORS_ORIGINS when configured; otherwise keep
  // the permissive default (reflect request Origin) for existing setups.
  origin: config.corsOrigins.length > 0 ? config.corsOrigins : true,
});

// Compress responses (brotli/gzip) for static assets and API JSON.
// Critical for tunnel access where bandwidth is limited.
await app.register(compress, { global: true });

// Tunnel access policy + Auth middleware for /api routes
app.addHook('onRequest', async (request, reply) => {
  // Every decision below reads the DECODED path: find-my-way decodes the path
  // before matching, so a raw `/%61pi/sites` runs the admin handler while a
  // `/api/` prefix test on `request.url` sees nothing to gate (an unauthenticated
  // read of the whole management API). See routeScope.ts.
  const urlPath = resolveRequestUrlPath(request.url);
  const scope = resolveRequestRouteScope(request.url, request.routeOptions?.url, ROUTE_SCOPE_DEPENDENCIES);
  if (isLikelyTunnelRequest(request as any)) {
    // Default: only OpenAI-compatible API paths + public brand assets are
    // reachable via the tunnel. Brand assets ship independently of the console
    // so a cascading instance can fetch this one's favicon while the control
    // page stays gated. Optional: allow dashboard/control UI + management APIs
    // when enabled in settings.
    const apiOk = isTunnelApiPath(urlPath);
    const brandAssetOk = isTunnelBrandAssetPath(urlPath);
    const dashboardOk = config.tunnelDashboardAccess && isTunnelDashboardPath(urlPath);
    if (!apiOk && !brandAssetOk && !dashboardOk) {
      // Return the reply: an async hook that sends and then resolves to
      // undefined lets Fastify run the onSend chain a second time while an
      // async onSend hook is still pending, which logs ERR_HTTP_HEADERS_SENT.
      return reply.code(403).send({
        error: 'Tunnel access denied',
        message: '当前隧道仅允许 API 访问。如需公网打开控制页，请在设置中开启「允许通过隧道访问控制台」。',
      });
    }
  }

  // The striped body-upload route authenticates itself; that exemption and the
  // public-route allowlist live in routeScope.ts, applied to both the matched
  // route pattern and the decoded path so encoding cannot dodge them.
  if (scope === 'admin') {
    await authMiddleware(request, reply);
  }
});

// Admin JSON APIs must not be cached by browsers / intermediate proxies.
// Token group and marketplace views go stale if GET /api/* is served from cache after sync.
app.addHook('onSend', async (request, reply, payload) => {
  const urlPath = (request.url || '').split('?')[0] || '/';
  reply.header('X-Content-Type-Options', 'nosniff');
  reply.header('X-Frame-Options', 'DENY');
  reply.header('Referrer-Policy', 'no-referrer');
  // base-uri/object-src/frame-ancestors are explicit rather than inherited:
  // object-src falls back to default-src ('self') and frame-ancestors is
  // already covered by X-Frame-Options, so the one that actually adds
  // protection is base-uri 'none' (no injected <base href> can retarget the
  // app's relative URLs). The app ships no <base>, <object> or <embed>.
  reply.header('Content-Security-Policy', "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline'; script-src 'self'; font-src 'self' data:; connect-src 'self'" + (process.env.NODE_ENV === 'development' ? ' ws: wss:' : ''));
  const isIconProxyPath = urlPath === '/api/site-favicon' || urlPath === '/api/brand-icon';
  if (urlPath.startsWith('/api/') && !isIconProxyPath) {
    reply.header('Cache-Control', 'no-store, no-cache, must-revalidate');
    reply.header('Pragma', 'no-cache');
  }
  return payload;
});

// Register API routes
await app.register(registerDesktopRoutes, {
  checkReady: async () => {
    try {
      await pingRuntimeDatabase();
      return true;
    } catch {
      return false;
    }
  },
});
await app.register(sitesRoutes);
await app.register(accountsRoutes);
await app.register(checkinRoutes);
await app.register(tokensRoutes);
await app.register(statsRoutes);
await app.register(authRoutes);
await app.register(settingsRoutes);
await app.register(tunnelRoutes);
await app.register(accountTokensRoutes);
await app.register(searchRoutes);
await app.register(eventsRoutes);
await app.register(siteAnnouncementsRoutes);
await app.register(updateCenterRoutes);
await app.register(taskRoutes);
await app.register(testRoutes);

await app.register(downstreamApiKeysRoutes);
await app.register(peerRoutes);

// Register probe logs routes
await app.register(registerProbeLogsRoutes);
await app.register(redactionRoutes);

// Register OpenAI-compatible proxy routes
await app.register(proxyRoutes);

// Serve static web frontend in production
const webDir = resolve(dirname(fileURLToPath(import.meta.url)), '../web');
if (existsSync(webDir)) {
  await app.register(fastifyStatic, {
    root: webDir,
    prefix: '/',
    // Serve from disk per request (wildcard: true). The previous
    // `wildcard: false` registered one route per file at boot, so a web build
    // swapped under a running server left every NEW chunk unroutable — the
    // request fell through to the SPA shell and the browser rejected the HTML
    // as a module — until a restart re-scanned dist/web.
    wildcard: true,
    setHeaders: (reply, filePath) => {
      const normalizedPath = normalize(filePath);
      if (normalizedPath.includes(`${sep}assets${sep}`)) {
        reply.header('Cache-Control', 'public, max-age=31536000, immutable');
        return;
      }
      if (normalizedPath.endsWith(`${sep}index.html`)) {
        reply.header('Cache-Control', 'no-cache');
      }
    },
  });
  // SPA fallback — the three branches (and why each of them returns the reply)
  // live in ./notFoundHandler.ts, which is covered by notFoundHandler.test.ts.
  app.setNotFoundHandler(createNotFoundHandler({ isSpaShellFallbackCandidate }));
}

// Legacy video task rows stored upstream tokens in plaintext. Migrate them
// before accepting requests; after a restored old backup the data-shape pass
// runs again without relying on a permanent marker.
const migratedVideoTaskTokens = await encryptLegacyProxyVideoTaskTokens();
if (migratedVideoTaskTokens > 0) {
  console.info(`[proxy-video-tasks] encrypted ${migratedVideoTaskTokens} legacy task credentials`);
}

const migratedCredentials = await encryptLegacyCredentials();
if (migratedCredentials.sealed > 0) {
  console.info(`[credentials] encrypted ${migratedCredentials.sealed} legacy credential values`);
}
if (migratedCredentials.upgraded > 0) {
  console.info(`[credentials] upgraded ${migratedCredentials.upgraded} v1 envelopes to purpose-scoped keys`);
}
if (migratedCredentials.resealed > 0) {
  console.info(`[credentials] re-sealed ${migratedCredentials.resealed} token rows copied under the account purpose`);
}
if (migratedCredentials.unreadable > 0) {
  console.warn(`[credentials] ${migratedCredentials.unreadable} sealed values could not be opened with the configured secret and were left untouched`);
}

// Start scheduler
await startScheduler();
await reloadBackupWebdavScheduler();
startSiteAnnouncementPolling();
startChannelProbeScheduler();
startSub2ApiManagedRefreshScheduler();
startUpdateCenterPolling();
void finalizeOtaOnBoot();
startUsageAggregationProjectorScheduler();
startAdminSnapshotWarmScheduler();
startRouteDecisionRefreshScheduler();
setLegacyProxyLogRetentionFallbackEnabled(!config.logCleanupConfigured || config.proxyLogRetentionDays > 0);
startProxyFileRetentionService();
app.addHook('onClose', async () => {
  stopScheduler();
  stopBackupWebdavScheduler();
  stopSiteAnnouncementPolling();
  stopUpdateCenterPolling();
  stopProxyFileRetentionService();
  stopProxyLogRetentionService();
  stopChannelProbeScheduler();
  await stopUsageAggregationProjectorScheduler();
  await stopAdminSnapshotWarmScheduler();
  stopRouteDecisionRefreshScheduler();
  await stopSub2ApiManagedRefreshScheduler();
  stopDispatcherCacheSweep();
});

// Start server
try {
  await app.listen({ port: config.port, host: config.listenHost });
  // Best-effort restore of previously enabled public tunnel
  void restoreCloudflareTunnelFromSettings();
  const summaryLines = buildStartupSummaryLines({
    port: config.port,
    host: config.listenHost,
    authToken: config.authToken,
  });
  for (const line of summaryLines) {
    console.log(line);
  }
} catch (err) {
  const message = err instanceof Error ? err.message : String(err);
  const isAddressInUse = /EADDRINUSE|address already in use/i.test(message);
  if (isAddressInUse) {
    // Port conflicts are the #1 reason a fresh desktop/server install "fails
    // silently". Print an actionable message (desktop users see it via the
    // crash dialog detail / log file) instead of a bare error.
    console.error('');
    console.error('==================================================');
    console.error(`Metapi 无法启动: 端口 ${config.port} 已被占用。`);
    console.error('');
    console.error(`当前监听地址: ${config.listenHost}:${config.port}`);
    console.error('可能原因: 另一个 Metapi 实例、本地 agent 或其它服务已占用该端口。');
    console.error('');
    console.error('解决办法:');
    console.error('  1) 桌面版: 设置环境变量 METAPI_DESKTOP_SERVER_PORT=其他端口后重启;');
    console.error('  2) 服务版: 设置环境变量 PORT=其他端口后重启;');
    console.error('  3) 或先停止占用 4000 端口的程序。');
    console.error('==================================================');
    console.error('');
  } else {
    app.log.error(err);
  }
  process.exit(1);
}
