import { and, eq, inArray, sql, type SQL } from 'drizzle-orm';
import { type db, runtimeDbDialect, schema } from '../db/index.js';

type ModelTable = typeof schema.siteDisabledModels | typeof schema.modelAvailability;

function modelWriteFailed(): never {
  // 数据库错误可能带有整批上游模型名和 SQL 参数。
  throw new Error('保存模型状态失败');
}

async function lockExactMysqlModelIds(
  database: typeof db, table: ModelTable, owner: SQL, names: string[],
) {
  // MySQL 的唯一索引按排序规则只比较前 191 个字符。用锁定读看到最新行，再按完整名称逐一核对。
  const rows: Array<{ id: number; modelName: string }> = await database.select({ id: table.id, modelName: table.modelName })
    .from(table).where(and(owner, inArray(table.modelName, names))).for('update').all().catch(modelWriteFailed);
  const ids = new Map(rows.map((row) => [row.modelName, row.id]));
  return names.map((name) => {
    const id = ids.get(name);
    if (id === undefined) throw new Error('模型名称不匹配，无法保存模型状态');
    return id;
  });
}

async function insertMissingModels<T extends ModelTable>(
  database: typeof db, table: T, owner: SQL, rows: T['$inferInsert'][],
) {
  if (!rows.length) return;
  const insert = database.insert(table).values(rows);
  if (runtimeDbDialect === 'mysql') {
    // INSERT IGNORE 会吞掉外键错误。用已有模型名自赋值，避免同批重复时更新自增主键触发冲突。
    await insert.onDuplicateKeyUpdate({ set: { modelName: sql`${table.modelName}` } }).run().catch(modelWriteFailed);
    await lockExactMysqlModelIds(database, table, owner, rows.map((row) => row.modelName));
  } else {
    await insert.onConflictDoNothing().run();
  }
}

export async function disableProbedModels(
  database: typeof db, accountId: number, siteId: number, modelNames: string[], checkedAt: string,
) {
  if (!modelNames.length) return;
  const { modelAvailability, siteDisabledModels } = schema;
  const account = eq(modelAvailability.accountId, accountId);
  const site = eq(siteDisabledModels.siteId, siteId);
  const disable = async (names: string[], targets: SQL) => {
    await database.update(modelAvailability).set({ available: false, checkedAt }).where(and(account, targets)).run();
    await insertMissingModels(database, siteDisabledModels, site, names.map((modelName) => ({ siteId, modelName })));
  };
  if (runtimeDbDialect === 'mysql') {
    const ids = await lockExactMysqlModelIds(database, modelAvailability, account, modelNames);
    return disable(modelNames, inArray(modelAvailability.id, ids));
  }
  // SQLite 和 PostgreSQL 保持逐条写入，避免大目录超出单条语句的参数上限。
  for (const name of modelNames) await disable([name], eq(modelAvailability.modelName, name));
}

export async function restoreAutomaticModelAvailability(
  database: typeof db, accountId: number, previous: Array<typeof schema.modelAvailability.$inferSelect>,
) {
  const table = schema.modelAvailability;
  const account = eq(table.accountId, accountId);
  await database.delete(table).where(and(account, eq(table.isManual, false))).run();
  // 刷新或重绑期间可能增删了手动模型。同名时保留当前手动配置，不恢复快照中的旧配置。
  const automatic = previous.filter((row) => !row.isManual).map(({ id: _id, ...row }) => ({ ...row, accountId }));
  await insertMissingModels(database, table, account, automatic);
}
