import { parseRecordOrEmpty } from '../shared/values.js';
import { desc, eq } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import { listCheckinPresets } from './checkinPresets/index.js';
import { classifyFailureReason } from './failureReasonService.js';

const presetLabels = new Map(listCheckinPresets().map(({ id, label }) => [id, label]));

/** Read a page of check-in history with display labels for preset and legacy outcomes. */
export async function listCheckinLogs({ accountId, limit, offset }: { accountId?: number; limit: number; offset: number }) {
  const rows = await db.select().from(schema.checkinLogs)
    .leftJoin(schema.accounts, eq(schema.checkinLogs.accountId, schema.accounts.id))
    .leftJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(accountId === undefined ? undefined : eq(schema.checkinLogs.accountId, accountId))
    .orderBy(desc(schema.checkinLogs.createdAt))
    .limit(limit)
    .offset(offset)
    .all();

  return rows.map((row) => {
    const { message, status, presetId } = row.checkin_logs;
    const failureReason = classifyFailureReason({ message, status });
    const outcomeLabel = !presetId && failureReason.code !== 'unknown_error'
      ? failureReason.title
      : message?.trim() || (status === 'success' ? '签到成功' : status === 'skipped' ? '签到已跳过' : '签到失败');
    const snapshot = parseRecordOrEmpty(row.checkin_logs.identitySnapshot);
    return {
      ...row,
      accounts: row.accounts ?? { username: snapshot.accountName ?? null },
      sites: row.sites ?? { name: snapshot.siteName ?? null },
      presetLabel: presetId ? (presetLabels.get(presetId) ?? presetId) : null,
      outcomeLabel,
      failureReason,
    };
  });
}
