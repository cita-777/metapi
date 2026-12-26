import { FastifyInstance } from 'fastify';
import { fetch } from 'undici';
import { config } from '../../config.js';
import { readRuntimeSettings, saveRuntimeSettings, retryPendingRuntimeSettings } from '../../services/runtimeSettingsService.js';
import { RuntimeSettingsValidationError } from '../../services/runtimeSettingRegistry.js';
import { db, runtimeDbDialect, schema } from '../../db/index.js';
import { upsertSetting } from '../../db/upsertSetting.js';
import * as routeRefreshWorkflow from '../../services/routeRefreshWorkflow.js';
import { getAllBrandNames } from '../../services/brandMatcher.js';
import { sendNotification } from '../../services/notifyService.js';
import {
  BackupImportError,
  exportBackup,
  exportBackupToWebdav,
  getBackupWebdavConfig,
  importBackup,
  importBackupFromWebdav,
  saveBackupWebdavConfig,
  type BackupExportType,
} from '../../services/backupService.js';
import { startBackgroundTask } from '../../services/backgroundTaskService.js';
import {
  maskConnectionString,
  migrateCurrentDatabase,
  normalizeMigrationInput,
  testDatabaseConnection,
  type MigrationDialect,
} from '../../services/databaseMigrationService.js';
import {
  parseRuntimeSettingsPayload,
  parseSystemProxyTestPayload,
  parseDatabaseMigrationPayload,
  parseBackupImportPayload,
  parseBackupWebdavConfigPayload,
  parseBackupWebdavExportPayload,
  parseNotificationTestPayload,
} from '../../contracts/settingsRoutePayloads.js';
import { formatUtcSqlDateTime } from '../../services/localTimeService.js';
import { getRequestClientIp } from '../../middleware/auth.js';
import { normalizeSiteProxyUrl, withExplicitProxyRequestInit } from '../../services/siteProxy.js';
import { performFactoryReset } from '../../services/factoryResetService.js';
import { clearUsageData } from '../../services/logCleanupService.js';

interface BackupWebdavConfigBody {
  enabled?: unknown;
  fileUrl?: unknown;
  username?: unknown;
  password?: unknown;
  clearPassword?: unknown;
  exportType?: unknown;
  autoSyncEnabled?: unknown;
  autoSyncCron?: unknown;
}

type RuntimeDatabaseConfig = {
  dialect: MigrationDialect;
  connectionString: string;
  ssl: boolean;
};

const DB_TYPE_SETTING_KEY = 'db_type';
const DB_URL_SETTING_KEY = 'db_url';
const DB_SSL_SETTING_KEY = 'db_ssl';
const SYSTEM_PROXY_TEST_PROBE_URL = 'https://www.gstatic.com/generate_204';
const SYSTEM_PROXY_TEST_TIMEOUT_MS = 15_000;

async function appendSettingsEvent(input: {
  type: 'checkin' | 'balance' | 'proxy' | 'status' | 'token';
  title: string;
  message: string;
  level?: 'info' | 'warning' | 'error';
}) {
  try {
    const createdAt = formatUtcSqlDateTime(new Date());
    await db.insert(schema.events).values({
      type: input.type,
      title: input.title,
      message: input.message,
      level: input.level || 'info',
      relatedType: 'settings',
      createdAt,
    }).run();
  } catch { }
}

function extractNestedErrorMessages(error: unknown): string[] {
  const messages: string[] = [];
  const visited = new Set<unknown>();
  let current: any = error;

  while (current && !visited.has(current)) {
    visited.add(current);
    const message = typeof current?.message === 'string' ? current.message.trim() : '';
    if (message) {
      messages.push(message);
    }
    current = current?.cause;
  }

  return messages;
}

function describeSystemProxyTestFailure(error: unknown): string {
  const messages = extractNestedErrorMessages(error);
  const detail = messages.find((message) => message && message !== 'fetch failed')
    || messages[0]
    || '未知错误';

  if (/ECONNREFUSED/i.test(detail)) {
    return '系统代理测试失败：连接被拒绝，请检查代理地址、端口和本地代理程序是否已启动';
  }

  if (/ETIMEDOUT|timed out|timeout/i.test(detail)) {
    return '系统代理测试失败：连接超时，请检查代理服务或当前网络是否可用';
  }

  if (/ENOTFOUND|EAI_AGAIN/i.test(detail)) {
    return '系统代理测试失败：域名解析失败，请检查网络或代理的 DNS 配置';
  }

  if (/ECONNRESET/i.test(detail)) {
    return '系统代理测试失败：连接被对端重置，请检查代理链路是否稳定';
  }

  if (/407/.test(detail) || /proxy authentication/i.test(detail)) {
    return '系统代理测试失败：代理要求认证，请检查用户名、密码或代理配置';
  }

  return `系统代理测试失败：${detail}`;
}

async function testSystemProxyConnectivity(proxyUrl: string) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), SYSTEM_PROXY_TEST_TIMEOUT_MS);
  const startedAt = Date.now();

  try {
    const response = await fetch(
      SYSTEM_PROXY_TEST_PROBE_URL,
      withExplicitProxyRequestInit(proxyUrl, {
        method: 'GET',
        signal: controller.signal,
        headers: {
          'cache-control': 'no-cache',
          'user-agent': 'metapi-system-proxy-tester/1.0',
        },
      }),
    );

    try {
      await response.arrayBuffer();
    } catch {
      // Ignore body drain failures; reachability is determined by receiving a response.
    }

    return {
      reachable: true,
      ok: response.ok,
      statusCode: response.status,
      latencyMs: Math.max(1, Date.now() - startedAt),
      probeUrl: SYSTEM_PROXY_TEST_PROBE_URL,
      finalUrl: response.url || SYSTEM_PROXY_TEST_PROBE_URL,
    };
  } catch (error: any) {
    if (error?.name === 'AbortError') {
      throw new Error(`系统代理测试超时（${Math.round(SYSTEM_PROXY_TEST_TIMEOUT_MS / 1000)}s）`);
    }
    throw new Error(describeSystemProxyTestFailure(error));
  } finally {
    clearTimeout(timeout);
  }
}

function parseJsonValue(raw: unknown): unknown {
  if (typeof raw !== 'string' || !raw) return undefined;
  try {
    return JSON.parse(raw);
  } catch {
    return undefined;
  }
}

function maskRuntimeConnection(dialect: MigrationDialect, connectionString: string): string {
  const normalized = connectionString.trim();
  if (dialect === 'sqlite' && !normalized) return '(default sqlite path)';
  return maskConnectionString(normalized);
}

async function loadSavedRuntimeDatabaseConfig(): Promise<RuntimeDatabaseConfig | null> {
  const settingsRows = await db.select().from(schema.settings).all();
  const map = new Map(settingsRows.map((row) => [row.key, row.value]));
  const rawDialect = parseJsonValue(map.get(DB_TYPE_SETTING_KEY));
  const rawConnection = parseJsonValue(map.get(DB_URL_SETTING_KEY));
  const rawSsl = parseJsonValue(map.get(DB_SSL_SETTING_KEY));
  if (typeof rawDialect !== 'string' || typeof rawConnection !== 'string') {
    return null;
  }

  try {
    const normalized = normalizeMigrationInput({
      dialect: rawDialect,
      connectionString: rawConnection,
      ssl: rawSsl,
    });
    return {
      dialect: normalized.dialect,
      connectionString: normalized.connectionString,
      ssl: normalized.ssl,
    };
  } catch {
    return null;
  }
}

function buildRuntimeDatabaseState(saved: RuntimeDatabaseConfig | null) {
  const activeDialect = runtimeDbDialect;
  const activeConnection = (config.dbUrl || '').trim();
  const activeSsl = config.dbSsl;
  const restartRequired = !!saved && (
    saved.dialect !== activeDialect ||
    saved.connectionString.trim() !== activeConnection ||
    saved.ssl !== activeSsl
  );

  return {
    active: {
      dialect: activeDialect,
      connection: maskRuntimeConnection(activeDialect, activeConnection),
      ssl: activeSsl,
    },
    saved: saved
      ? {
        dialect: saved.dialect,
        connection: maskRuntimeConnection(saved.dialect, saved.connectionString),
        ssl: saved.ssl,
      }
      : null,
    restartRequired,
  };
}

export async function settingsRoutes(app: FastifyInstance) {
  app.get('/api/settings/workspace', async () => ({ workspaceName: config.workspaceName }));
  await app.get('/api/settings/runtime', async (request) => {
    const currentAdminIp = getRequestClientIp(request);
    return readRuntimeSettings(currentAdminIp);
  });

  app.get('/api/settings/brand-list', async () => {
    return { brands: getAllBrandNames() };
  });

  app.post<{ Body: unknown }>('/api/settings/system-proxy/test', async (request, reply) => {
    const parsedBody = parseSystemProxyTestPayload(request.body);
    if (!parsedBody.success) {
      return reply.code(400).send({
        success: false,
        message: parsedBody.error,
      });
    }

    const rawProxyUrl = parsedBody.data.proxyUrl === undefined
      ? config.systemProxyUrl
      : String(parsedBody.data.proxyUrl || '').trim();
    const normalizedProxyUrl = rawProxyUrl
      ? normalizeSiteProxyUrl(rawProxyUrl)
      : '';

    if (!rawProxyUrl) {
      return reply.code(400).send({
        success: false,
        message: '请先填写系统代理地址',
      });
    }

    if (!normalizedProxyUrl) {
      return reply.code(400).send({
        success: false,
        message: '系统代理地址无效，请填写合法的 http(s)/socks 代理 URL',
      });
    }

    try {
      const result = await testSystemProxyConnectivity(normalizedProxyUrl);
      return {
        success: true,
        proxyUrl: normalizedProxyUrl,
        ...result,
      };
    } catch (error: any) {
      return reply.code(502).send({
        success: false,
        message: error?.message || '系统代理测试失败',
      });
    }
  });

  app.put<{ Body: unknown; Querystring: { view?: string } }>('/api/settings/runtime', async (request, reply) => {
    try {
      const currentAdminIp = getRequestClientIp(request);
      if (request.query.view === 'management') {
        return await saveRuntimeSettings(request.body, currentAdminIp);
      }
      const parsed = parseRuntimeSettingsPayload(request.body);
      if (!parsed.success) return reply.code(400).send({ success: false, message: parsed.error });
      if (parsed.data.proxyToken === '') {
        return reply.code(400).send({ success: false, message: '下游访问令牌必须以 sk- 开头' });
      }
      return await saveRuntimeSettings(parsed.data, currentAdminIp);
    } catch (error) {
      if (error instanceof RuntimeSettingsValidationError) return reply.code(400).send({ success: false, message: error.message });
      throw error;
    }
  });

  app.post('/api/settings/runtime/apply', async () => retryPendingRuntimeSettings());

  app.get('/api/settings/database/runtime', async () => {
    const saved = await loadSavedRuntimeDatabaseConfig();
    return {
      success: true,
      ...buildRuntimeDatabaseState(saved),
    };
  });

  app.put<{ Body: unknown }>('/api/settings/database/runtime', async (request, reply) => {
    try {
      const parsedBody = parseDatabaseMigrationPayload(request.body);
      if (!parsedBody.success) {
        return reply.code(400).send({
          success: false,
          message: parsedBody.error,
        });
      }

      const normalized = normalizeMigrationInput(parsedBody.data);
      await upsertSetting(DB_TYPE_SETTING_KEY, normalized.dialect);
      await upsertSetting(DB_URL_SETTING_KEY, normalized.connectionString);
      await upsertSetting(DB_SSL_SETTING_KEY, normalized.ssl);

      await appendSettingsEvent({
        type: 'status',
        title: '数据库运行配置已更新',
        message: `已保存运行数据库配置：${normalized.dialect}${normalized.ssl ? ' (SSL)' : ''}（重启后生效）`,
      });

      const saved: RuntimeDatabaseConfig = {
        dialect: normalized.dialect,
        connectionString: normalized.connectionString,
        ssl: normalized.ssl,
      };

      return {
        success: true,
        message: '数据库运行配置已保存，重启容器后生效',
        ...buildRuntimeDatabaseState(saved),
      };
    } catch (err: any) {
      return reply.code(400).send({
        success: false,
        message: err?.message || '数据库运行配置保存失败',
      });
    }
  });

  app.post<{ Body: unknown }>('/api/settings/database/test-connection', async (request, reply) => {
    try {
      const parsedBody = parseDatabaseMigrationPayload(request.body);
      if (!parsedBody.success) {
        return reply.code(400).send({
          success: false,
          message: parsedBody.error,
        });
      }

      const result = await testDatabaseConnection(parsedBody.data);
      return {
        success: true,
        message: '目标数据库连接成功',
        ...result,
      };
    } catch (err: any) {
      return reply.code(400).send({
        success: false,
        message: err?.message || '数据库连接失败',
      });
    }
  });

  app.post<{ Body: unknown }>('/api/settings/database/migrate', async (request, reply) => {
    try {
      const parsedBody = parseDatabaseMigrationPayload(request.body);
      if (!parsedBody.success) {
        return reply.code(400).send({
          success: false,
          message: parsedBody.error,
        });
      }

      const result = await migrateCurrentDatabase(parsedBody.data);
      appendSettingsEvent({
        type: 'status',
        title: '数据库迁移已完成',
        message: `目标 ${result.dialect}，已迁移站点 ${result.rows.sites}、账号 ${result.rows.accounts}、令牌 ${result.rows.accountTokens}、路由 ${result.rows.tokenRoutes}、通道 ${result.rows.routeChannels}、设置 ${result.rows.settings}`,
      });
      return {
        success: true,
        message: '数据库迁移完成',
        ...result,
      };
    } catch (err: any) {
      return reply.code(400).send({
        success: false,
        message: err?.message || '数据库迁移失败',
      });
    }
  });

  await app.get<{ Querystring: { type?: string } }>('/api/settings/backup/export', async (request, reply) => {
    const rawType = String(request.query.type || 'all').trim().toLowerCase();
    const type: BackupExportType = rawType === 'accounts' || rawType === 'preferences' ? rawType : 'all';
    if (rawType && !['all', 'accounts', 'preferences'].includes(rawType)) {
      return reply.code(400).send({ success: false, message: '导出类型无效，仅支持 all/accounts/preferences' });
    }
    return await exportBackup(type);
  });

  app.post<{ Body: unknown }>('/api/settings/backup/import', async (request, reply) => {
    const parsedBody = parseBackupImportPayload(request.body);
    if (!parsedBody.success) {
      return reply.code(400).send({ success: false, message: '导入数据格式错误：需要 JSON 对象' });
    }

    try {
      return await importBackup(parsedBody.data.data);
    } catch (error) {
      if (error instanceof BackupImportError) return reply.code(error.statusCode).send(error.result);
      throw error;
    }
  });

  app.get('/api/settings/backup/webdav', async () => {
    return getBackupWebdavConfig();
  });

  app.put<{ Body: BackupWebdavConfigBody }>('/api/settings/backup/webdav', async (request, reply) => {
    try {
      const parsedBody = parseBackupWebdavConfigPayload(request.body);
      if (!parsedBody.success) {
        return reply.code(400).send({
          success: false,
          message: parsedBody.error,
        });
      }

      const body = parsedBody.data;
      const result = await saveBackupWebdavConfig({
        enabled: body.enabled === undefined ? undefined : body.enabled === true,
        fileUrl: body.fileUrl === undefined ? undefined : String(body.fileUrl || ''),
        username: body.username === undefined ? undefined : String(body.username || ''),
        password: body.password === undefined ? undefined : String(body.password),
        clearPassword: body.clearPassword === true,
        exportType: body.exportType === undefined ? undefined : String(body.exportType || '') as BackupExportType,
        autoSyncEnabled: body.autoSyncEnabled === undefined ? undefined : body.autoSyncEnabled === true,
        autoSyncCron: body.autoSyncCron === undefined ? undefined : String(body.autoSyncCron || ''),
      });
      return result;
    } catch (err: any) {
      return reply.code(400).send({
        success: false,
        message: err?.message || 'WebDAV 配置保存失败',
      });
    }
  });

  app.post<{ Body: { type?: string } }>('/api/settings/backup/webdav/export', async (request, reply) => {
    try {
      const parsedBody = parseBackupWebdavExportPayload(request.body);
      if (!parsedBody.success) {
        return reply.code(400).send({
          success: false,
          message: parsedBody.error,
        });
      }

      const rawType = typeof parsedBody.data.type === 'string' ? parsedBody.data.type.trim().toLowerCase() : '';
      const type: BackupExportType | undefined = rawType === 'all' || rawType === 'accounts' || rawType === 'preferences'
        ? rawType
        : undefined;
      return await exportBackupToWebdav(type);
    } catch (err: any) {
      return reply.code(400).send({
        success: false,
        message: err?.message || 'WebDAV 导出失败',
      });
    }
  });

  app.post('/api/settings/backup/webdav/import', async (_, reply) => {
    try { return await importBackupFromWebdav(); }
    catch (error) {
      if (error instanceof BackupImportError) return reply.code(error.statusCode).send(error.result);
      return reply.code(400).send({ success: false, message: error instanceof Error ? error.message : 'WebDAV 导入失败' });
    }
  });

  app.post<{ Body: unknown }>('/api/settings/notify/test', async (request, reply) => {
    const parsedBody = parseNotificationTestPayload(request.body);
    if (!parsedBody.success) return reply.code(400).send({ success: false, message: parsedBody.error });
    // 指定渠道时只测这一个，不打扰其他已启用的渠道。
    const { channel } = parsedBody.data;
    const result = await sendNotification('测试通知', '这是一条来自 Metapi 的已保存通知渠道连通性测试。', 'info', {
      bypassThrottle: true, manualTest: true, ...(channel ? { channels: [channel] } : {}),
    });
    const success = result.attempted > 0 && result.failed === 0;
    return reply.code(result.succeeded > 0 ? 200 : 400).send({
      ...result, success, anySucceeded: result.succeeded > 0,
      message: result.attempted === 0 ? '未启用任何通知渠道，请先开启并保存至少一种通知方式' : `通知测试：成功 ${result.succeeded}/${result.attempted}，失败 ${result.failed}`,
    });
  });

  app.post('/api/settings/maintenance/clear-cache', async (_, reply) => {
    const deletedModelAvailability = (await db.delete(schema.modelAvailability).run()).changes;
    const deletedRouteChannels = (await db.delete(schema.routeChannels).run()).changes;
    const deletedTokenRoutes = (await db.delete(schema.tokenRoutes).run()).changes;

    const { task, reused } = startBackgroundTask(
      {
        type: 'maintenance',
        title: '清理缓存并重建路由',
        dedupeKey: 'refresh-models-and-rebuild-routes',
        notifyOnFailure: true,
        successMessage: (currentTask) => {
          const rebuild = (currentTask.result as any)?.rebuild;
          if (!rebuild) return '缓存清理后重建路由已完成';
          return `缓存清理后重建完成：新增路由 ${rebuild.createdRoutes}，移除旧路由 ${rebuild.removedRoutes ?? 0}，新增通道 ${rebuild.createdChannels}，移除通道 ${rebuild.removedChannels}`;
        },
        failureMessage: (currentTask) => `缓存清理后重建失败：${currentTask.error || '未知错误'}`,
      },
      async () => routeRefreshWorkflow.refreshModelsAndRebuildRoutes(),
    );

    return reply.code(202).send({
      success: true,
      queued: true,
      reused,
      jobId: task.id,
      message: '缓存已清理，重建路由已开始执行',
      deletedModelAvailability,
      deletedRouteChannels,
      deletedTokenRoutes,
    });
  });

  app.post('/api/settings/maintenance/clear-usage', async () => {
    const { deletedProxyLogs } = await clearUsageData();

    appendSettingsEvent({
      type: 'status',
      title: '占用统计与使用日志已清理',
      message: `已清理使用日志 ${deletedProxyLogs} 条，并重置路由与账号占用统计`,
      level: 'warning',
    });

    return {
      success: true,
      message: '占用统计已清理',
      deletedProxyLogs,
    };
  });

  app.post('/api/settings/maintenance/factory-reset', async (_, reply) => {
    try {
      await performFactoryReset();
      return {
        success: true,
      };
    } catch (err: any) {
      return reply.code(err?.statusCode === 409 ? 409 : 500).send({
        success: false,
        message: err?.message || '重新初始化系统失败',
      });
    }
  });
}
