import { db, schema } from '../db/index.js';
import { asRecord, parseJsonSafe } from '../shared/values.js';
import { formatUtcSqlDateTime } from './localTimeService.js';
import type { ProxySourceSnapshot } from './proxySourceSnapshot.js';

type ProxyLogInsertInput = Omit<typeof schema.proxyLogs.$inferInsert, 'id' | 'sourceSnapshot' | 'billingDetails'> & {
  sourceSnapshot?: ProxySourceSnapshot | null;
  billingDetails?: unknown;
};

export function parseProxyLogBillingDetails(value: unknown): Record<string, unknown> | null {
  return asRecord(typeof value === 'string' ? parseJsonSafe(value) : value);
}

// Drizzle 始终按表定义列出 INSERT 的列。缺列由启动迁移修复，删掉属性重试仍是同一条 SQL。
export async function insertProxyLog(input: ProxyLogInsertInput): Promise<void> {
  const { sourceSnapshot, billingDetails, ...row } = input;
  await db.insert(schema.proxyLogs).values({
    ...row,
    sourceSnapshot: sourceSnapshot == null ? null : JSON.stringify(sourceSnapshot),
    billingDetails: billingDetails == null ? null : JSON.stringify(billingDetails),
    retryCount: row.retryCount ?? 0,
    createdAt: row.createdAt || formatUtcSqlDateTime(new Date()),
  }).run();
}
