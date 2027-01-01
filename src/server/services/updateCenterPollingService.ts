import { randomUUID } from 'node:crypto';
import { and, eq } from 'drizzle-orm';
import { z } from 'zod';
import { parseJsonSafe } from '../shared/values.js';
import { backgroundErrorSummary, summarizeError } from '../shared/errors.js';
import { db, schema } from '../db/index.js';
import { insertEvent } from './eventStore.js';
import { formatUtcSqlDateTime } from './localTimeService.js';
import { notificationTestSchema } from '../../shared/adminOperations.js';
import { sendNotification, type NotificationChannel } from './notifyService.js';
import { loadUpdateCenterConfig } from './updateCenterConfigService.js';
import { refreshUpdateCenterStatusCache } from './updateCenterStatusService.js';
import { patchUpdateCenterRuntimeState } from './updateCenterRuntimeStateService.js';
import type { UpdateReminderCandidate } from '../../shared/updateCenterReminder.js';
import { parseReleaseVersion } from '../../../scripts/runtime/update-contract.mjs';

const DEFAULT_UPDATE_CENTER_INTERVAL_MS = 15 * 60 * 1000;

let pollingTimer: ReturnType<typeof setInterval> | null = null;
let syncRunning = false;
const LEGACY_DELIVERY_KEY = 'update_center_notification_delivery_v1';
const channels = notificationTestSchema.shape.channel.unwrap().array();
const deliverySchema = z.object({
  candidateKey: z.string(),
  checkedAt: z.string(),
  failedChannels: channels,
  unconfirmedChannels: channels.optional(),
  pendingId: z.string().min(1).optional(),
}).refine(({ unconfirmedChannels, failedChannels }) =>
  !unconfirmedChannels?.some((channel) => failedChannels.includes(channel)));
type DeliveryRecord = z.infer<typeof deliverySchema>;
let unsavedReceipt: { claim: string; record: DeliveryRecord } | null = null;

class ReminderError extends Error {}

function parseDelivery(value: string | null, candidateKey?: string): DeliveryRecord {
  const parsed = deliverySchema.safeParse(parseJsonSafe(value ?? ''));
  if (!parsed.success || (candidateKey && parsed.data.candidateKey !== candidateKey)) {
    throw new ReminderError('更新提醒回执无效，请核对通知记录');
  }
  return parsed.data;
}

async function confirmDelivery(key: string, claim: string, record: DeliveryRecord) {
  // 只补存同一次投递的回执。没有回执时，重启也不能把已登记的请求再发一次。
  unsavedReceipt = { claim, record };
  const saved = await db.update(schema.settings).set({ value: JSON.stringify(record) })
    .where(and(eq(schema.settings.key, key), eq(schema.settings.value, claim))).run();
  unsavedReceipt = null;
  if (!saved.changes) throw new ReminderError('更新提醒回执无效，请核对通知记录');
  return record;
}

async function deliverReminder(
  candidate: UpdateReminderCandidate,
  checkedAt: string,
  legacyRetry: NotificationChannel[] | undefined,
): Promise<DeliveryRecord> {
  const { candidateKey } = candidate;
  // 切换正式版和开发版后再切回来，也不能覆盖另一版的未确认回执。
  const key = `update_center_notification:${candidateKey}`;
  const { settings, events } = schema;
  const stored = await db.select().from(settings).where(eq(settings.key, key)).get();
  const previous = stored ? parseDelivery(stored.value, candidateKey) : null;
  if (previous?.pendingId) {
    if (unsavedReceipt && unsavedReceipt.claim === stored?.value) {
      return confirmDelivery(key, unsavedReceipt.claim, unsavedReceipt.record);
    }
    throw new ReminderError('上次更新提醒未收到回执，不再自动重发');
  }
  if (previous && !previous.failedChannels.length) return previous;
  if (!previous) {
    // 旧版只记录“失败”，没有区分明确拒绝和回执丢失。保留已投递的结果。
    const old = await db.select().from(settings).where(eq(settings.key, LEGACY_DELIVERY_KEY)).get();
    const legacy = old && parseDelivery(old.value);
    const same = legacy?.candidateKey === candidateKey ? legacy : undefined;
    if (same || legacyRetry?.length) {
      return {
        candidateKey, checkedAt: same?.checkedAt ?? checkedAt, failedChannels: [],
        unconfirmedChannels: same?.failedChannels ?? legacyRetry,
      };
    }
  }

  const event = buildReminderEvent(candidate);
  const claim = JSON.stringify({ candidateKey, checkedAt, pendingId: randomUUID(), failedChannels: [] });
  await db.transaction(async (tx: typeof db) => {
    if (stored?.value) {
      const claimed = await tx.update(settings).set({ value: claim })
        .where(and(eq(settings.key, key), eq(settings.value, stored.value))).run();
      if (!claimed.changes) throw new ReminderError('更新提醒已由其他进程处理');
      return;
    }
    await tx.insert(settings).values({ key, value: claim }).run();
    const existing = await tx.select({ id: events.id }).from(events).where(and(
      eq(events.relatedType, 'update_center'), eq(events.title, event.title), eq(events.message, event.message),
    )).get();
    if (!existing) await insertEvent(tx, {
      ...event, type: 'status', level: 'info', relatedType: 'update_center', createdAt: checkedAt,
    });
  });

  const delivery = await sendNotification(event.title, event.message, 'info', {
    bypassThrottle: true, ...(previous ? { channels: previous.failedChannels } : {}),
  });
  if (delivery.disabled && previous) return confirmDelivery(key, claim, previous);
  const unconfirmed = [...(previous?.unconfirmedChannels ?? []), ...(delivery.unconfirmedChannels ?? [])];
  return confirmDelivery(key, claim, {
    candidateKey, checkedAt, unconfirmedChannels: unconfirmed,
    failedChannels: delivery.failedChannels.filter((channel) => !unconfirmed.includes(channel)),
  });
}

function buildReminderEvent(candidate: UpdateReminderCandidate) {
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
    if (!candidate || candidate.candidateKey === previousRuntime.lastNotifiedCandidateKey) return;
    const pending = previousRuntime.pendingNotification;
    const result = await deliverReminder(candidate, checkedAt,
      pending?.candidateKey === candidate.candidateKey ? pending.failedChannels : undefined,
    ).catch((error: unknown) => {
      // 这里的驱动异常可能带有整段 SQL 和参数，不能写入对外展示的检查结果。
      if (error instanceof ReminderError) throw error;
      throw new ReminderError(`更新提醒处理失败（${backgroundErrorSummary(error)}）`);
    });
    const { failedChannels, unconfirmedChannels = [] } = result;
    if (failedChannels.length || unconfirmedChannels.length) {
      await patchUpdateCenterRuntimeState({
        lastCheckedAt: checkedAt,
        pendingNotification: failedChannels.length ? { candidateKey: candidate.candidateKey, failedChannels } : null,
        lastCheckError: failedChannels.length
          ? `更新提醒发送失败：${failedChannels.join(', ')}`
          : `更新提醒回执未确认，不再自动重发：${unconfirmedChannels.join(', ')}`,
      });
      return;
    }
    await patchUpdateCenterRuntimeState({
      pendingNotification: null,
      lastNotifiedCandidateKey: candidate.candidateKey,
      lastNotifiedAt: result.checkedAt,
    });
  } catch (error) {
    // 定时任务没有等待者，状态文件只读时也不能让错误传出。
    try {
      await patchUpdateCenterRuntimeState({
        lastCheckedAt: checkedAt,
        lastCheckError: summarizeError(error, '未知更新错误'),
      });
    } catch (stateError) {
      console.warn('[UpdateCenter] 检查失败且无法保存诊断', backgroundErrorSummary(error), backgroundErrorSummary(stateError));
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
  pollingTimer.unref();
  void runSyncOnce();
  return { intervalMs: safeIntervalMs };
}

export function stopUpdateCenterPolling() {
  if (!pollingTimer) return;
  clearInterval(pollingTimer);
  pollingTimer = null;
}

export const __runUpdateCenterSyncForTests = runSyncOnce;

export const __resetUpdateCenterDeliveryCacheForTests = () => { unsavedReceipt = null; };
