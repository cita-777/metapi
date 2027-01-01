import { eq, isNull, like, or, sql, type SQLWrapper } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import { formatUtcSqlDateTime } from './localTimeService.js';

function normalizedCreatedAtSql(column: SQLWrapper) {
  return sql<string>`replace(substr(${column}, 1, 19), 'T', ' ')`;
}

// 旧的后台任务和令牌同步写入了 toISOString()。保留毫秒，整秒与其他事件使用同一排序键。
function normalizedEventTime(column: SQLWrapper) {
  return sql<string>`case when ${column} like '____-__-__T__:__:__.___Z'
    then replace(replace(substr(${column}, 1, 23), 'T', ' '), '.000', '')
    else ${normalizedCreatedAtSql(column)} end`;
}

export async function repairStoredCreatedAtValues(now = new Date()): Promise<void> {
  const repairedAt = formatUtcSqlDateTime(now);

  const tables = [schema.events, schema.proxyLogs, schema.checkinLogs];
  for (const table of tables) {
    await db.update(table).set({ createdAt: repairedAt })
      .where(or(isNull(table.createdAt), eq(table.createdAt, ''))).run();
  }
  for (const table of tables) {
    const normalize = table === schema.events ? normalizedEventTime : normalizedCreatedAtSql;
    await db.update(table).set({ createdAt: normalize(table.createdAt) })
      .where(like(table.createdAt, '%T%')).run();
  }
}
