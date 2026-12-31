import { eq } from 'drizzle-orm';
import type { AnySQLiteColumn, SQLiteTable } from 'drizzle-orm/sqlite-core';
import { db } from './index.js';

type InsertRunResult = {
  changes?: number;
  lastInsertRowid?: number;
} | null | undefined;

export function getInsertedRowId(result: InsertRunResult): number | null {
  const insertedId = result?.lastInsertRowid ?? 0;
  return insertedId > 0 ? insertedId : null;
}

export function requireInsertedRowId(result: InsertRunResult, errorMessage: string): number {
  const insertedId = getInsertedRowId(result);
  if (insertedId == null) {
    throw new Error(errorMessage);
  }
  return insertedId;
}

export type TableWithId = SQLiteTable & { id: AnySQLiteColumn<{ data: number; notNull: true }> };

export async function insertAndGetById<T extends TableWithId>(input: {
  txDb?: typeof db;
  table: T;
  values: T['$inferInsert'];
  insertErrorMessage: string;
  loadErrorMessage?: string;
}): Promise<T['$inferSelect']> {
  const txDb = input.txDb ?? db;
  const inserted = await txDb.insert(input.table).values(input.values).run();
  const insertedId = requireInsertedRowId(inserted, input.insertErrorMessage);
  const created = await txDb.select().from(input.table).where(eq(input.table.id, insertedId)).get();
  if (!created) {
    throw new Error(input.loadErrorMessage ?? input.insertErrorMessage);
  }
  return created;
}
