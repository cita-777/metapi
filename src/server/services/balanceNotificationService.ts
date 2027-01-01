import { createHash, randomUUID } from 'node:crypto';
import { and, eq, exists } from 'drizzle-orm';
import { z } from 'zod';
import { config } from '../config.js';
import { db, schema } from '../db/index.js';
import { insertEvent } from './eventStore.js';
import { formatUtcSqlDateTime } from './localTimeService.js';
import { forUpdate } from '../db/dialectQueries.js';
import { parseSettingValue, upsertSetting } from '../db/upsertSetting.js';
import type { BalanceInfo } from './platforms/base.js';
import { sendNotification } from './notifyService.js';
import { getOauthInfoFromAccount } from './oauth/oauthAccount.js';

const stateSchema = z.object({
  revision: z.number().int(),
  identity: z.string(),
  threshold: z.number(),
  below: z.boolean(),
  notified: z.boolean(),
  observedAt: z.string(),
  attemptedAt: z.number().default(0),
  pendingId: z.string().optional(),
});

type Account = typeof schema.accounts.$inferSelect;

function balanceIdentity(account: Account) {
  return createHash('sha256').update(JSON.stringify([
    account.siteId, account.accessToken || account.apiToken, account.oauthProvider, account.oauthAccountKey,
  ])).digest('hex');
}

/** 仅消费本次成功读取、平台已确认币种的货币余额。持久状态按账号身份代次隔离。 */
export async function observeAccountBalance(account: Account, siteName: string, balance: BalanceInfo) {
  if (balance.currency !== 'USD' || !Number.isFinite(balance.balance) || getOauthInfoFromAccount(account)) return;
  const identity = balanceIdentity(account);
  const threshold = config.notifyBalanceThresholdUsd;
  const below = balance.balance < threshold;
  const key = `balance_alert_state:${account.id}`;
  const now = Date.now();
  const revision = account.identityRevision;
  const owner = and(eq(schema.accounts.id, account.id), eq(schema.accounts.identityRevision, revision));

  async function transition(database: typeof db) {
    const stored = await database.select().from(schema.settings).where(eq(schema.settings.key, key)).get();
    const previous = stateSchema.safeParse(parseSettingValue(stored?.value ?? null)).data;
    if (!below) return previous?.below ? { event: false, notify: false } : null;
    const same = previous?.below && previous.identity === identity
      && previous.revision === revision && previous.threshold === threshold;
    const notify = config.notifyEnabled && config.notifyBalance;
    if (same && (!notify || previous.notified || previous.pendingId
      || now - previous.attemptedAt < config.notifyCooldownSec * 1000)) return null;
    return { event: !same, notify };
  }

  // 稳态刷新只读。需要变更时先锁定当前身份，再复核，避免并发观测各自投递。
  if (!await transition(db)) return;
  const pending = await db.transaction(async (tx: typeof db) => {
    // 备份恢复可能复用行号和代次，锁住现有行后仍需要核对实际身份。
    const current = await forUpdate(tx.select().from(schema.accounts).where(owner)).get();
    if (!current || balanceIdentity(current) !== identity) return;
    const change = await transition(tx);
    if (!change) return;
    const state = {
      identity, revision, threshold, below, notified: false, observedAt: new Date(now).toISOString(),
      attemptedAt: change.notify ? now : 0,
      pendingId: change.notify ? randomUUID() : undefined,
    };
    await upsertSetting(key, state, tx);
    if (change.event) {
      await insertEvent(tx, {
        type: 'balance',
        title: '账号余额不足',
        message: `账号 #${account.id} 余额 $${balance.balance.toFixed(4)}，阈值 $${threshold.toFixed(4)}`,
        level: 'warning',
        relatedId: account.id,
        relatedType: 'account',
        createdAt: formatUtcSqlDateTime(new Date(now)),
      });
    }
    return change.notify ? state : undefined;
  });
  if (!pending) return;

  const result = await sendNotification('账号余额不足', `${account.username || `#${account.id}`} @ ${siteName}：余额 $${balance.balance.toFixed(4)}，低于阈值 $${threshold.toFixed(4)}`, 'warning');
  if (!result.succeeded && result.unconfirmedChannels?.length) {
    console.warn('[Balance] 低余额提醒投递结果未确认，本次低余额期间不再重复发送');
    return;
  }
  // 等待回执期间可能已恢复余额、再次跌破阈值或更换身份。只确认本次登记。
  await db.update(schema.settings)
    .set({ value: JSON.stringify({ ...pending, pendingId: undefined, notified: result.succeeded > 0 }) })
    .where(and(
      eq(schema.settings.key, key),
      eq(schema.settings.value, JSON.stringify(pending)),
      exists(db.select({ id: schema.accounts.id }).from(schema.accounts).where(owner)),
    )).run();
}
