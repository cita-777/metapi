import type { SQLiteInsertValue } from 'drizzle-orm/sqlite-core';
import { type db, schema } from '../db/index.js';
import { parseStoredUtcDateTime } from './localTimeService.js';

type EventInput = Omit<SQLiteInsertValue<typeof schema.events>, 'createdAt'> & { createdAt: Date | string };

// 事件按文本索引排序。整秒与历史 SQL 时间相同，有毫秒时保留三位。
export function eventTime(value: Date | string) {
  const date = parseStoredUtcDateTime(value);
  if (!date) throw new Error('事件时间无效');
  return date.toISOString().replace('T', ' ').replace(/(?:\.000)?Z$/, '');
}

export async function insertEvent(database: typeof db, event: EventInput) {
  await database.insert(schema.events).values({ ...event, createdAt: eventTime(event.createdAt) }).run();
}
