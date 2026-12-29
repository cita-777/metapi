import { and, eq, sql } from 'drizzle-orm';
import { type db, runtimeDbDialect, schema } from '../db/index.js';

async function insertMissingModels<T extends typeof schema.siteDisabledModels | typeof schema.modelAvailability>(
  database: typeof db, table: T, rows: T['$inferInsert'][],
) {
  if (!rows.length) return;
  const insert = database.insert(table).values(rows);
  if (runtimeDbDialect === 'mysql') {
    // INSERT IGNORE 会吞掉外键错误。用已有模型名自赋值，避免同批重复时更新自增主键触发冲突。
    await insert.onDuplicateKeyUpdate({ set: { modelName: sql`${table.modelName}` } }).run();
  } else {
    await insert.onConflictDoNothing().run();
  }
}

export async function disableProbedModels(
  database: typeof db, accountId: number, siteId: number, modelNames: string[], checkedAt: string,
) {
  for (const modelName of modelNames) {
    await database.update(schema.modelAvailability).set({ available: false, checkedAt })
      .where(and(eq(schema.modelAvailability.accountId, accountId), eq(schema.modelAvailability.modelName, modelName)))
      .run();
    await insertMissingModels(database, schema.siteDisabledModels, [{ siteId, modelName }]);
  }
}

export async function restoreAutomaticModelAvailability(
  database: typeof db, accountId: number, previous: Array<typeof schema.modelAvailability.$inferSelect>,
) {
  const table = schema.modelAvailability;
  await database.delete(table).where(and(eq(table.accountId, accountId), eq(table.isManual, false))).run();
  // 刷新或重绑期间可能增删了手动模型。同名时保留当前手动配置，不恢复快照中的旧配置。
  const automatic = previous.filter((row) => !row.isManual).map(({ id: _id, ...row }) => ({ ...row, accountId }));
  await insertMissingModels(database, table, automatic);
}
