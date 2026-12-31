import { eq, isNull, like, or, sql, type SQLWrapper } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import { formatUtcSqlDateTime } from './localTimeService.js';

function normalizedCreatedAtSql(column: SQLWrapper) {
  return sql<string>`replace(substr(${column}, 1, 19), 'T', ' ')`;
}

export async function repairStoredCreatedAtValues(now = new Date()): Promise<void> {
  const repairedAt = formatUtcSqlDateTime(now);

  const tables = [schema.events, schema.proxyLogs, schema.checkinLogs];
  for (const table of tables) {
    await db.update(table).set({ createdAt: repairedAt })
      .where(or(isNull(table.createdAt), eq(table.createdAt, ''))).run();
  }
  for (const table of tables) {
    await db.update(table).set({ createdAt: normalizedCreatedAtSql(table.createdAt) })
      .where(like(table.createdAt, '%T%')).run();
  }
}
