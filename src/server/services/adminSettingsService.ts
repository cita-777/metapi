import { fetch } from 'undici';
import {
  emptyCommandSchema, maintenanceCommandSchema, notificationTestSchema,
  proxyTestSettingsSchema, runtimeSettingsPatchSchema,
} from '../../shared/adminOperations.js';
import { config } from '../config.js';
import { db, schema } from '../db/index.js';
import { AdminOperationError, guardAdminOperation, parseAdminInput, recordSettingsEvent } from './adminOperationGuard.js';
import { getAllBrandNames } from './brandMatcher.js';
import { performFactoryReset } from './factoryResetService.js';
import { clearUsageData } from './logCleanupService.js';
import { sendNotification } from './notifyService.js';
import { queueModelRefreshAndRouteRebuild } from './routeRefreshWorkflow.js';
import { RuntimeSettingsValidationError } from './runtimeSettingRegistry.js';
import { readRuntimeSettings, retryPendingRuntimeSettings, saveRuntimeSettings, serializeRuntimeSettingsWrite } from './runtimeSettingsService.js';
import { normalizeSiteProxyUrl, withExplicitProxyRequestInit } from './siteProxy.js';

export function readWorkspace() {
  return { workspaceName: config.workspaceName };
}

export function listSettingsBrands() {
  return { brands: getAllBrandNames() };
}

export function readAdminSettings(clientIp: string) {
  return guardAdminOperation('读取运行时设置失败', () => readRuntimeSettings(clientIp));
}

export async function saveAdminSettings(input: unknown, clientIp: string) {
  const patch = parseAdminInput(runtimeSettingsPatchSchema, input, '系统设置请求参数无效');
  return guardAdminOperation('设置保存结果未确认，请重新读取设置', async () => {
    try {
      return await saveRuntimeSettings(patch, clientIp);
    } catch (error) {
      // 注册表错误可含用户填写的规则、IP 或任意键名。
      if (error instanceof RuntimeSettingsValidationError) throw new AdminOperationError('INVALID_INPUT', '系统设置请求参数无效');
      throw error;
    }
  });
}

export async function applyPendingSettings(input: unknown) {
  parseAdminInput(emptyCommandSchema, input);
  return guardAdminOperation('设置仍有运行应用失败，请重试或重启服务', retryPendingRuntimeSettings);
}

export async function testNotification(input: unknown) {
  const { channel } = parseAdminInput(notificationTestSchema, input, '通知渠道无效');
  return guardAdminOperation('通知渠道投递失败，请检查地址、凭据和服务端状态', async () => {
    const result = await sendNotification('测试通知', '这是一条来自 Metapi 的已保存通知渠道连通性测试。', 'info', {
      bypassThrottle: true, manualTest: true, ...(channel ? { channels: [channel] } : {}),
    });
    return {
      ...result, success: result.attempted > 0 && result.failed === 0, anySucceeded: result.succeeded > 0,
      message: !result.attempted ? '未启用任何通知渠道，请先开启并保存至少一种通知方式'
        : `通知测试：成功 ${result.succeeded}/${result.attempted}，失败 ${result.failed}`,
    };
  });
}

function proxyFailure(error: unknown) {
  const seen = new Set<Error>();
  while (error instanceof Error && !seen.has(error)) {
    seen.add(error);
    const detail = error.message;
    if (/ECONNREFUSED/i.test(detail)) return '系统代理测试失败：连接被拒绝，请检查代理地址、端口和本地代理程序是否已启动';
    if (/ETIMEDOUT|timed out|timeout/i.test(detail)) return '系统代理测试失败：连接超时，请检查代理服务或当前网络是否可用';
    if (/ENOTFOUND|EAI_AGAIN/i.test(detail)) return '系统代理测试失败：域名解析失败，请检查网络或代理的 DNS 配置';
    if (/ECONNRESET/i.test(detail)) return '系统代理测试失败：连接被对端重置，请检查代理链路是否稳定';
    if (/407|proxy authentication/i.test(detail)) return '系统代理测试失败：代理要求认证，请检查用户名、密码或代理配置';
    error = error.cause;
  }
  return '系统代理测试失败';
}

export async function testSystemProxy(input: unknown, signal?: AbortSignal) {
  const { proxyUrl = config.systemProxyUrl } = parseAdminInput(proxyTestSettingsSchema, input);
  const normalized = normalizeSiteProxyUrl(proxyUrl);
  if (!normalized) throw new AdminOperationError('INVALID_INPUT', proxyUrl.trim()
    ? '系统代理地址无效，请填写合法的 http(s)/socks 代理 URL' : '请先填写系统代理地址');
  const probeUrl = 'https://www.gstatic.com/generate_204';
  const startedAt = Date.now();
  const timeout = AbortSignal.timeout(15_000);
  try {
    const response = await fetch(probeUrl, withExplicitProxyRequestInit(normalized, {
      method: 'GET', signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
      headers: { 'cache-control': 'no-cache', 'user-agent': 'metapi-system-proxy-tester/1.0' },
    }));
    await response.body?.cancel().catch(() => {});
    return { reachable: true, ok: response.ok, statusCode: response.status, latencyMs: Math.max(1, Date.now() - startedAt), probeUrl };
  } catch (error) {
    throw new AdminOperationError('UPSTREAM_FAILED', proxyFailure(error));
  }
}

let maintenanceRunning = false;

export async function runAdminMaintenance(input: unknown) {
  const { action } = parseAdminInput(maintenanceCommandSchema, input);
  if (maintenanceRunning) throw new AdminOperationError('CONFLICT', '维护操作正在执行');
  maintenanceRunning = true;
  try {
    return await guardAdminOperation('维护结果未确认，请先核实系统状态', () => serializeRuntimeSettingsWrite(async () => {
      if (action === 'factory-reset') {
        await performFactoryReset();
        return { action };
      }
      if (action === 'clear-usage') {
        const { deletedProxyLogs } = await clearUsageData();
        await recordSettingsEvent('占用统计与使用日志已清理', `已清理使用日志 ${deletedProxyLogs} 条，并重置路由与账号占用统计`, 'status', 'warning');
        return { action, deletedProxyLogs };
      }
      const deleted = await db.transaction(async (tx: typeof db) => ({
        deletedModelAvailability: (await tx.delete(schema.modelAvailability).run()).changes,
        deletedRouteChannels: (await tx.delete(schema.routeChannels).run()).changes,
        deletedTokenRoutes: (await tx.delete(schema.tokenRoutes).run()).changes,
      }));
      try {
        const { task, reused } = queueModelRefreshAndRouteRebuild();
        return { action, ...deleted, rebuild: { taskId: task.id, reused } };
      } catch {
        return { action, ...deleted, rebuild: null };
      }
    }));
  } finally {
    maintenanceRunning = false;
  }
}
