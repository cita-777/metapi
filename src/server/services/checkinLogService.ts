import { desc, eq } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import { listCheckinPresets } from './checkinPresets/index.js';
import { classifyFailureReason } from './failureReasonService.js';

const presetLabels = new Map(listCheckinPresets().map(({ id, label }) => [id, label]));

export function describeCheckinLog({ message, status, presetId }: Pick<typeof schema.checkinLogs.$inferSelect, 'message' | 'status' | 'presetId'>) {
  const failureReason = classifyFailureReason({ message, status });
  const outcomeLabel = !presetId && failureReason.code !== 'unknown_error'
    ? failureReason.title
    : message?.trim() || (status === 'success' ? '签到成功' : status === 'skipped' ? '签到已跳过' : '签到失败');
  return { presetLabel: presetId ? (presetLabels.get(presetId) ?? presetId) : null, outcomeLabel, failureReason };
}

/** 原版列表直接使用关联账号和站点。只在声明支持空账号的查询视图中展示已解除关联的历史。 */
export async function listCheckinLogs({ accountId, limit, offset }: { accountId?: number; limit: number; offset: number }) {
  const rows = await db.select().from(schema.checkinLogs)
    .innerJoin(schema.accounts, eq(schema.checkinLogs.accountId, schema.accounts.id))
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(accountId === undefined ? undefined : eq(schema.checkinLogs.accountId, accountId))
    .orderBy(desc(schema.checkinLogs.createdAt), desc(schema.checkinLogs.id))
    .limit(limit)
    .offset(offset)
    .all();

  return rows.map((row) => ({ ...row, ...describeCheckinLog(row.checkin_logs) }));
}
