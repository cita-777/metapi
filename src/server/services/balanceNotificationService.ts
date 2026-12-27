import { createHash } from 'node:crypto';
import { and, eq } from 'drizzle-orm';
import { z } from 'zod';
import { config } from '../config.js';
import { db, schema } from '../db/index.js';
import { upsertSetting } from '../db/upsertSetting.js';
import type { BalanceInfo } from './platforms/base.js';
import { formatUtcSqlDateTime } from './localTimeService.js';
import { sendNotification } from './notifyService.js';
import { getOauthInfoFromAccount } from './oauth/oauthAccount.js';

const stateSchema = z.object({ revision: z.number().int(), identity: z.string(), threshold: z.number(), below: z.boolean(), notified: z.boolean(), observedAt: z.string(), attemptedAt: z.number().default(0) });

/** 仅消费本次成功读取、平台已确认币种的货币余额；持久状态按账号身份代次隔离。 */
export async function observeAccountBalance(account: typeof schema.accounts.$inferSelect, siteName: string, balance: BalanceInfo) {
  if (balance.currency !== 'USD' || !Number.isFinite(balance.balance) || getOauthInfoFromAccount(account)) return;
  const identity = createHash('sha256').update(JSON.stringify([account.siteId, account.accessToken || account.apiToken, account.oauthProvider, account.oauthAccountKey])).digest('hex');
  const threshold = config.notifyBalanceThresholdUsd;
  const below = balance.balance < threshold;
  const key = `balance_alert_state:${account.id}`;
  const now = Date.now();
  const decision = await db.transaction(async (tx: typeof db) => {
    const locked = await tx.update(schema.accounts).set({ updatedAt: new Date().toISOString() })
      .where(and(eq(schema.accounts.id, account.id), eq(schema.accounts.identityRevision, account.identityRevision))).run();
    if (locked.changes !== 1) return null;
    const stored = await tx.select().from(schema.settings).where(eq(schema.settings.key, key)).get();
    const previous = (() => {
      try { const parsed = stateSchema.safeParse(JSON.parse(stored?.value ?? 'null')); return parsed.success ? parsed.data : null; } catch { return null; }
    })();
    const sameCondition = previous?.identity === identity && previous.revision === account.identityRevision && previous.threshold === threshold && previous.below;
    const alreadyNotified = !!sameCondition && previous.notified;
    const cooling = !!sameCondition && now - previous.attemptedAt < config.notifyCooldownSec * 1000;
    const notify = config.notifyEnabled && config.notifyBalance && below && !alreadyNotified && !cooling;
    const next = { identity, revision: account.identityRevision, threshold, below, notified: below && (alreadyNotified || notify), observedAt: new Date(now).toISOString(), attemptedAt: notify ? now : previous?.attemptedAt ?? 0 };
    await upsertSetting(key, next, tx);
    return { notify, event: below && !sameCondition, next };
  });
  if (!decision) return;
  if (decision.event) {
    await db.insert(schema.events).values({
      type: 'balance',
      title: '账号余额不足',
      message: `账号 #${account.id} 余额 $${balance.balance.toFixed(4)}，阈值 $${threshold.toFixed(4)}`,
      level: 'warning',
      relatedId: account.id,
      relatedType: 'account',
      createdAt: formatUtcSqlDateTime(new Date(now)),
    }).run();
  }
  if (!decision.notify) return;
  const result = await sendNotification('账号余额不足', `${account.username || `#${account.id}`} @ ${siteName}：余额 $${balance.balance.toFixed(4)}，低于阈值 $${threshold.toFixed(4)}`, 'warning');
  if (result.succeeded > 0) return;
  await db.transaction(async (tx: typeof db) => {
    const locked = await tx.update(schema.accounts).set({ updatedAt: new Date().toISOString() }).where(and(eq(schema.accounts.id, account.id), eq(schema.accounts.identityRevision, account.identityRevision))).run();
    if (locked.changes !== 1) return;
    const row = await tx.select().from(schema.settings).where(eq(schema.settings.key, key)).get();
    if (row?.value !== JSON.stringify(decision.next)) return;
    await upsertSetting(key, { ...decision.next, notified: false }, tx);
  });
}
