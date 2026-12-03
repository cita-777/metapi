import { and, eq } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import { formatUtcSqlDateTime } from './localTimeService.js';
import { upsertSetting } from '../db/upsertSetting.js';
import { config as serverConfig } from '../config.js';
import { sendNotification, type NotificationChannel } from './notifyService.js';
import { loadUpdateCenterConfig } from './updateCenterConfigService.js';
import { refreshUpdateCenterStatusCache } from './updateCenterStatusService.js';
import { patchUpdateCenterRuntimeState } from './updateCenterRuntimeStateService.js';
import type { UpdateReminderCandidate } from './updateCenterReminderService.js';
import { parseReleaseVersion } from '../shared/stableVersion.js';

const DEFAULT_UPDATE_CENTER_INTERVAL_MS = 15 * 60 * 1000;

let pollingTimer: ReturnType<typeof setInterval> | null = null;
let syncRunning = false;
const DELIVERY_KEY = 'update_center_notification_delivery_v1';
type DeliveryRecord = { candidateKey: string; failedChannels: NotificationChannel[]; checkedAt: string };
let cachedDelivery: { scope: string; record: DeliveryRecord } | null = null;

async function loadDelivery(candidateKey: string): Promise<DeliveryRecord | null> {
  const scope = JSON.stringify([serverConfig.dbType, serverConfig.dbUrl, serverConfig.dataDir]);
  if (cachedDelivery?.scope === scope && cachedDelivery.record.candidateKey === candidateKey) return cachedDelivery.record;
  const row = await db.select().from(schema.settings).where(eq(schema.settings.key, DELIVERY_KEY)).get();
  if (!row?.value) return null;
  const value = JSON.parse(row.value) as DeliveryRecord;
  if (value.candidateKey !== candidateKey || typeof value.checkedAt !== 'string' || !Array.isArray(value.failedChannels)
    || !value.failedChannels.every((channel) => ['webhook', 'telegram', 'smtp', 'bark', 'serverchan'].includes(channel))) return null;
  cachedDelivery = { scope, record: value };
  return value;
}
async function saveDelivery(record: DeliveryRecord): Promise<void> {
  // 发送结果先留在进程中；数据库或runtime确认写入失败时，下一轮只重试确认。
  cachedDelivery = { scope: JSON.stringify([serverConfig.dbType, serverConfig.dbUrl, serverConfig.dataDir]), record };
  await upsertSetting(DELIVERY_KEY, record);
}

function summarizeError(error: unknown): string {
  if (error instanceof Error && error.message) return error.message;
  return String(error || 'unknown update error');
}

function buildReminderEvent(candidate: UpdateReminderCandidate | null) {
  if (!candidate) return null;
  return {
    title: '发现 Metapi 新版本',
    message: `官方${parseReleaseVersion(candidate.tagName)?.channel === 'development' ? '开发版' : '正式版'} ${candidate.displayVersion} 已发布，可前往更新中心一键升级。`,
  };
}

async function runSyncOnce(): Promise<void> {
  if (syncRunning) return;
  syncRunning = true;
  const checkedAt = formatUtcSqlDateTime(new Date());
  try {
    const config = await loadUpdateCenterConfig();
    if (!config.enabled || !config.autoCheck) return;
    const { candidate, previousRuntime } = await refreshUpdateCenterStatusCache(checkedAt);
    if (candidate && candidate.candidateKey !== previousRuntime.lastNotifiedCandidateKey) {
      const event = buildReminderEvent(candidate);
      if (event) {
        // 同一候选的文案是稳定的；状态文件标记写入失败时复用已经落库的提醒。
        const existing = await db.select({ id: schema.events.id }).from(schema.events).where(and(
          eq(schema.events.relatedType, 'update_center'), eq(schema.events.title, event.title), eq(schema.events.message, event.message),
        )).get();
        if (!existing) await db.insert(schema.events).values({
          type: 'status',
          title: event.title,
          message: event.message,
          level: 'info',
          relatedType: 'update_center',
          createdAt: checkedAt,
        }).run();
        const recorded = await loadDelivery(candidate.candidateKey);
        const retry = previousRuntime.pendingNotification;
        const channels = recorded?.failedChannels
          ?? (retry?.candidateKey === candidate.candidateKey ? retry.failedChannels : undefined);
        const delivery = channels?.length === 0 ? null
          : await sendNotification(event.title, event.message, 'info', { bypassThrottle: true, ...(channels ? { channels } : {}) });
        const result: DeliveryRecord = { candidateKey: candidate.candidateKey, failedChannels: delivery?.failedChannels || [], checkedAt };
        await saveDelivery(result);
        if (result.failedChannels.length) {
          await patchUpdateCenterRuntimeState({ pendingNotification: { candidateKey: candidate.candidateKey, failedChannels: result.failedChannels } });
          throw new Error(`update notification delivery failed: ${result.failedChannels.join(', ')}`);
        }
        await patchUpdateCenterRuntimeState({
          pendingNotification: null,
          lastNotifiedCandidateKey: candidate.candidateKey,
          lastNotifiedAt: checkedAt,
        });
      }
    }
  } catch (error) {
    // Polling is fire-and-forget from the scheduler.  Persisting diagnostics
    // is best-effort so a read-only/corrupt runtime cannot create an unhandled
    // rejection on the timer callback itself.
    try {
      await patchUpdateCenterRuntimeState({
        lastCheckedAt: checkedAt,
        lastCheckError: summarizeError(error),
      });
    } catch {
      // The original check failure remains the observable outcome.
    }
  } finally {
    syncRunning = false;
  }
}

export function startUpdateCenterPolling(intervalMs = DEFAULT_UPDATE_CENTER_INTERVAL_MS) {
  stopUpdateCenterPolling();
  const safeIntervalMs = Number.isFinite(intervalMs)
    ? Math.max(10_000, Math.min(2_147_483_647, Math.trunc(intervalMs)))
    : DEFAULT_UPDATE_CENTER_INTERVAL_MS;
  pollingTimer = setInterval(() => {
    void runSyncOnce();
  }, safeIntervalMs);
  pollingTimer.unref?.();
  void runSyncOnce();
  return { intervalMs: safeIntervalMs };
}

export function stopUpdateCenterPolling() {
  if (!pollingTimer) return;
  clearInterval(pollingTimer);
  pollingTimer = null;
}

export const __runUpdateCenterSyncForTests = runSyncOnce;

export const __resetUpdateCenterDeliveryCacheForTests = () => { cachedDelivery = null; };
