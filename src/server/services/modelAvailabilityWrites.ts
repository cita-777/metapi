import { and, eq, inArray, sql, type SQL } from 'drizzle-orm';
import { type db, runtimeDbDialect, schema } from '../db/index.js';
import { forUpdate, mysqlDuplicateUpdate } from '../db/dialectQueries.js';
import { AccountUpdateConflictError } from './accountIdentityTransaction.js';

type ModelTable = typeof schema.siteDisabledModels | typeof schema.modelAvailability;
export type StoredModel = Pick<typeof schema.modelAvailability.$inferSelect, 'id' | 'modelName'>;

function modelNameOf(model: string | StoredModel) {
  return typeof model === 'string' ? model : model.modelName;
}

function modelWriteFailed(): never {
  // 数据库错误可能带有整批上游模型名和 SQL 参数。
  throw new Error('保存模型状态失败');
}

async function lockExactMysqlModelIds(
  database: typeof db, table: ModelTable, owner: SQL, models: string[] | StoredModel[],
) {
  // MySQL 的唯一索引按排序规则只比较前 191 个字符。用锁定读看到最新行，再按完整名称逐一核对。
  const rows = await forUpdate(database.select({ id: table.id, modelName: table.modelName })
    .from(table).where(and(owner, inArray(table.modelName, models.map(modelNameOf))))).all().catch(modelWriteFailed);
  const ids = new Map(rows.map((row) => [row.modelName, row.id]));
  return models.map((model) => {
    const id = ids.get(modelNameOf(model));
    if (typeof model !== 'string' && id !== model.id) throw new AccountUpdateConflictError('模型目录已更新，丢弃旧探测结果');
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
    await mysqlDuplicateUpdate(insert, { modelName: sql`${table.modelName}` }).catch(modelWriteFailed);
    await lockExactMysqlModelIds(database, table, owner, rows.map((row) => row.modelName));
  } else {
    await insert.onConflictDoNothing().run();
  }
}

export async function disableProbedModels(
  database: typeof db, accountId: number, siteId: number, models: string[] | StoredModel[], checkedAt: string,
) {
  if (!models.length) return;
  const { modelAvailability, siteDisabledModels } = schema;
  const account = eq(modelAvailability.accountId, accountId);
  const site = eq(siteDisabledModels.siteId, siteId);
  const markUnavailable = (target: SQL, expectedId?: number) => database.update(modelAvailability)
    .set({ available: false, checkedAt })
    .where(and(account, target, expectedId === undefined ? undefined : eq(modelAvailability.id, expectedId))).run();
  const disableAtSite = (names: string[]) =>
    insertMissingModels(database, siteDisabledModels, site, names.map((modelName) => ({ siteId, modelName })));
  if (runtimeDbDialect === 'mysql') {
    const ids = await lockExactMysqlModelIds(database, modelAvailability, account, models);
    await markUnavailable(inArray(modelAvailability.id, ids));
    return disableAtSite(models.map(modelNameOf));
  }
  // SQLite 和 PostgreSQL 保持逐条写入，避免大目录超出单条语句的参数上限。
  for (const model of models) {
    const name = modelNameOf(model);
    const expectedId = typeof model === 'string' ? undefined : model.id;
    const updated = await markUnavailable(eq(modelAvailability.modelName, name), expectedId);
    if (expectedId !== undefined && updated.changes !== 1) throw new AccountUpdateConflictError('模型目录已更新，丢弃旧探测结果');
    await disableAtSite([name]);
  }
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
