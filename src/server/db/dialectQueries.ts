import { sql, type SQL, type SQLWrapper } from 'drizzle-orm';
import type { SQLiteInsertBase, SQLiteTable, SQLiteUpdateSetSource } from 'drizzle-orm/sqlite-core';
import { runtimeDbDialect, type db } from './index.js';

// 表和选择结果统一按 SQLite schema 推断。只有实际执行对应方言时，才使用它额外提供的方法。
export function forUpdate<Q extends SQLWrapper>(query: Q, dialect = runtimeDbDialect): Q {
  // SQLite 的顶层事务已经串行。
  if (dialect === 'sqlite') return query;
  return (query as Q & { for(mode: 'update'): Q }).for('update');
}

export function mysqlDuplicateUpdate<T extends SQLiteTable, R>(
  insert: SQLiteInsertBase<T, 'async', R>,
  set: SQLiteUpdateSetSource<T>,
) {
  const mysql = insert as typeof insert & {
    onDuplicateKeyUpdate(config: { set: typeof set }): { run(): Promise<R> };
  };
  return mysql.onDuplicateKeyUpdate({ set }).run();
}

export function externalSqlExecutor(tx: typeof db) {
  const client = tx as typeof tx & { execute(statement: SQL): Promise<Record<string, unknown>[]> };
  return (statement: string) => client.execute(sql.raw(statement));
}
