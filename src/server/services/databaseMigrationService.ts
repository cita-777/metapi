import { getTableColumns, getTableName } from 'drizzle-orm';
import { config } from '../config.js';
import { asTrimmedString } from '../shared/values.js';
import { parseSettingValue } from '../db/upsertSetting.js';
import currentSchemaContract from '../db/generated/schemaContract.json' with { type: 'json' };
import { db, schema } from '../db/index.js';
import { externalSqlExecutor } from '../db/dialectQueries.js';
import { advanceRestoredPostgresSequences } from '../db/schemaSql.js';
import { usageInteger } from '../db/usageInteger.js';
import { prepareUpdateCenterDatabaseAttempt } from './updateCenterDatabaseCompatibility.js';
import { compareMysqlDatabases, isCurrentDatabase } from './runtimeDatabaseIdentity.js';
import {
  createLegacySchemaInspector,
  createRuntimeSchemaClient,
  ensureRuntimeDatabaseSchema,
  queryRuntimeRows,
  type RuntimeSchemaClient,
  type RuntimeSchemaDialect,
} from '../db/runtimeSchemaBootstrap.js';

export type MigrationDialect = RuntimeSchemaDialect;

export interface DatabaseMigrationInput {
  dialect?: unknown;
  connectionString?: unknown;
  overwrite?: unknown;
  ssl?: unknown;
}

export interface NormalizedDatabaseMigrationInput {
  dialect: MigrationDialect;
  connectionString: string;
  overwrite: boolean;
  ssl: boolean;
}

// 父表先于子表写入；覆盖时按相反顺序删除。调试跟踪和管理视图缓存不属于可迁移的业务数据。
const migrationTables = [
  'sites', 'siteApiEndpoints', 'siteAnnouncements', 'siteDisabledModels',
  'accounts', 'accountTokens', 'checkinLogs', 'modelAvailability', 'tokenModelAvailability',
  'tokenRoutes', 'routeGroupSources', 'oauthRouteUnits', 'oauthRouteUnitMembers', 'routeChannels',
  'downstreamApiKeys', 'proxyLogs', 'proxyVideoTasks', 'proxyFiles', 'events',
  'resourceIdentityOperations', 'siteDayUsage', 'siteHourUsage', 'modelDayUsage',
  'insightDayUsage', 'analyticsProjectionCheckpoints',
] as const satisfies readonly (keyof typeof schema)[];

type MigrationTable = (typeof migrationTables)[number];
type BackupSnapshot = {
  version: string;
  timestamp: number;
  accounts: Partial<Record<MigrationTable, Array<Record<string, unknown>>>>;
  preferences: { settings: Array<{ key: string; value: unknown }> };
};

export interface DatabaseMigrationSummary {
  dialect: MigrationDialect;
  connection: string;
  overwrite: boolean;
  version: string;
  timestamp: number;
  rows: Record<MigrationTable | 'settings', number>;
}

type SqlClient = RuntimeSchemaClient;
type SettingRow = typeof schema.settings.$inferSelect;

interface InsertStatement {
  table: string;
  columns: string[];
  values: unknown[];
}

const DIALECTS: MigrationDialect[] = ['sqlite', 'mysql', 'postgres'];
const RUNTIME_DATABASE_SETTING_KEYS = new Set(['db_type', 'db_url', 'db_ssl']);
type SchemaContractShape = {
  tables: Record<string, {
    columns: Record<string, {
      logicalType: string | null;
    }>;
  }>;
};
type LogicalColumnTypeShape = string | null;
const schemaContract = currentSchemaContract as SchemaContractShape;

function asBoolean(value: unknown, fallback: boolean): boolean {
  if (typeof value === 'boolean') return value;
  if (typeof value === 'number') return value !== 0;
  if (typeof value === 'string') {
    const normalized = value.trim().toLowerCase();
    if (['1', 'true', 'yes', 'on'].includes(normalized)) return true;
    if (['0', 'false', 'no', 'off'].includes(normalized)) return false;
  }
  return fallback;
}

function getColumnLogicalType(
  table: string,
  column: string,
  contract: SchemaContractShape = schemaContract,
): LogicalColumnTypeShape | null {
  return contract.tables[table]?.columns[column]?.logicalType ?? null;
}

function serializeJsonColumnValue(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  if (typeof value === 'string') return value;
  return JSON.stringify(value);
}

function serializeColumnValue(
  table: string,
  column: string,
  value: unknown,
  contract: SchemaContractShape = schemaContract,
): unknown {
  if (value == null) return null;
  switch (getColumnLogicalType(table, column, contract)) {
    case 'json': return serializeJsonColumnValue(value);
    case 'boolean': return asBoolean(value, false);
    case 'bigint': return usageInteger(value);
    case 'integer':
    case 'real': return Number(value);
    default: return String(value);
  }
}

function assertDialectUrl(dialect: MigrationDialect, connectionString: string): void {
  if (dialect === 'sqlite') return;
  let parsed: URL;
  try {
    parsed = new URL(connectionString);
  } catch {
    throw new Error(`数据库连接串无效：${dialect} 需要合法 URL`);
  }

  if (dialect === 'postgres' && parsed.protocol !== 'postgres:' && parsed.protocol !== 'postgresql:') {
    throw new Error('PostgreSQL 连接串必须以 postgres:// 或 postgresql:// 开头');
  }

  if (dialect === 'mysql' && parsed.protocol !== 'mysql:') {
    throw new Error('MySQL 连接串必须以 mysql:// 开头');
  }
}

function normalizeSqliteTarget(raw: string): string {
  if (!raw) throw new Error('SQLite 目标路径不能为空');
  const trimmed = raw.trim();
  if (!trimmed) throw new Error('SQLite 目标路径不能为空');
  if (trimmed === ':memory:') return trimmed;

  const lower = trimmed.toLowerCase();
  if (lower.startsWith('file://')) {
    const parsed = new URL(trimmed);
    return decodeURIComponent(parsed.pathname);
  }
  if (lower.startsWith('sqlite://')) {
    return trimmed.slice('sqlite://'.length).trim();
  }

  // Guard against accidentally saving a network URL under sqlite dialect.
  // This would be treated as a local sqlite file path and produce a broken runtime DB.
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed)) {
    throw new Error('SQLite 连接串不能是网络 URL，请先选择 MySQL 或 PostgreSQL');
  }
  return trimmed;
}

export function normalizeMigrationInput(input: DatabaseMigrationInput): NormalizedDatabaseMigrationInput {
  const rawDialect = asTrimmedString(input.dialect).toLowerCase();
  if (!DIALECTS.includes(rawDialect as MigrationDialect)) {
    throw new Error('数据库方言无效，仅支持 sqlite/mysql/postgres');
  }

  const dialect = rawDialect as MigrationDialect;
  let connectionString = asTrimmedString(input.connectionString);
  if (!connectionString) {
    throw new Error('数据库连接串不能为空');
  }

  if (dialect === 'sqlite') {
    connectionString = normalizeSqliteTarget(connectionString);
  } else {
    assertDialectUrl(dialect, connectionString);
  }

  return {
    dialect,
    connectionString,
    overwrite: input.overwrite === undefined ? true : asBoolean(input.overwrite, true),
    ssl: asBoolean(input.ssl, false),
  };
}

export function maskConnectionString(connectionString: string): string {
  try {
    const parsed = new URL(connectionString);
    if (parsed.protocol === 'mysql:') return parsed.protocol + '//' + parsed.host + parsed.pathname;
    if (!parsed.password) return connectionString;
    parsed.password = '***';
    return parsed.toString();
  } catch {
    return connectionString;
  }
}

function quoteIdent(dialect: MigrationDialect, identifier: string): string {
  return dialect === 'mysql' ? `\`${identifier}\`` : `"${identifier}"`;
}

export class DatabaseTargetConflictError extends Error {}
const SELF_MIGRATION = '不能将当前数据库迁移到自身';
const UNKNOWN_TARGET = '无法确认目标数据库与当前数据库不同，已停止迁移';

async function toBackupSnapshot(mysqlTarget?: SqlClient): Promise<BackupSnapshot> {
  return db.transaction(async (tx: typeof db) => {
    if (mysqlTarget) {
      const identity = await compareMysqlDatabases(
        externalSqlExecutor(tx),
        (statement) => queryRuntimeRows(mysqlTarget, statement),
      ).catch(() => 'unknown');
      if (identity === 'same') throw new DatabaseTargetConflictError(SELF_MIGRATION);
      if (identity !== 'different') throw new DatabaseTargetConflictError(UNKNOWN_TARGET);
    }
    const accounts: BackupSnapshot['accounts'] = {};
    for (const key of migrationTables) {
      accounts[key] = await tx.select().from(schema[key]).all();
    }
    // 已清理的日志不会复制到目标库，其自增序列可能从仍保留的最大 ID 继续。
    const lastRetainedLogId = (accounts.proxyLogs ?? []).reduce((max, row) => Math.max(max, Number(row.id)), 0);
    for (const checkpoint of accounts.analyticsProjectionCheckpoints ?? []) {
      checkpoint.lastProxyLogId = Math.min(Number(checkpoint.lastProxyLogId), lastRetainedLogId);
      if (Number(checkpoint.recomputeFromId) > lastRetainedLogId) checkpoint.recomputeFromId = null;
    }
    const settingsRows: SettingRow[] = await tx.select().from(schema.settings).all();
    return {
      version: 'live-db-snapshot',
      timestamp: Date.now(),
      accounts,
      preferences: {
        settings: settingsRows.map((row) => ({ key: row.key, value: parseSettingValue(row.value) })),
      },
    };
  }, { isolationLevel: 'repeatable read' });
}

async function createClient(input: NormalizedDatabaseMigrationInput): Promise<SqlClient> {
  return createRuntimeSchemaClient(input);
}

async function ensureTargetState(client: SqlClient, overwrite: boolean): Promise<void> {
  if (overwrite) return;
  const inspector = createLegacySchemaInspector(client);
  for (const table of ['settings', ...migrationTables.map((key) => getTableName(schema[key]))]) {
    if (!await inspector.tableExists(table)) continue;
    const hasRows = await client.queryScalar(`SELECT 1 FROM ${quoteIdent(client.dialect, table)} LIMIT 1`);
    if (hasRows) throw new DatabaseTargetConflictError('目标数据库已包含数据。若确认覆盖，请勾选“覆盖目标数据库现有数据”');
  }
}

async function clearTargetData(client: SqlClient): Promise<void> {
  const tables = migrationTables.map((key) => getTableName(schema[key])).reverse();
  for (const table of ['admin_snapshots', ...tables, 'settings']) {
    await client.execute(`DELETE FROM ${quoteIdent(client.dialect, table)}`);
  }
}

function buildStatements(
  snapshot: BackupSnapshot,
  contract: SchemaContractShape = schemaContract,
): InsertStatement[] {
  const statements: InsertStatement[] = [];
  for (const key of migrationTables) {
    const table = getTableName(schema[key]);
    const fields = Object.entries(getTableColumns(schema[key]));
    for (const row of snapshot.accounts[key] ?? []) {
      const statement: InsertStatement = { table, columns: [], values: [] };
      for (const [field, { name }] of fields) {
        const value = field in row ? row[field] : row[name];
        if (value === undefined) continue;
        statement.columns.push(name);
        // 已迁移的统计游标和日桶必须配套，源进程持有的租约仅对源库有效。
        const lease = key === 'analyticsProjectionCheckpoints' && name.startsWith('lease_');
        statement.values.push(lease ? null : serializeColumnValue(table, name, value, contract));
      }
      statements.push(statement);
    }
  }

  for (const row of snapshot.preferences.settings) {
    if (RUNTIME_DATABASE_SETTING_KEYS.has(row.key)) {
      continue;
    }
    statements.push({
      table: 'settings',
      columns: ['key', 'value'],
      values: [row.key, JSON.stringify(row.value ?? null)],
    });
  }

  return statements;
}

function buildInsertSql(dialect: MigrationDialect, statement: InsertStatement): { sqlText: string; params: unknown[] } {
  const table = quoteIdent(dialect, statement.table);
  const columns = statement.columns.map((item) => quoteIdent(dialect, item)).join(', ');
  const placeholders = statement.columns.map((_, index) => (dialect === 'postgres' ? `$${index + 1}` : '?')).join(', ');
  const params = statement.values.map((value) => {
    if (dialect === 'sqlite' && typeof value === 'boolean') {
      return value ? 1 : 0;
    }
    return value;
  });
  return {
    sqlText: `INSERT INTO ${table} (${columns}) VALUES (${placeholders})`,
    params,
  };
}

async function insertAllRows(client: SqlClient, statements: InsertStatement[]) {
  let settings = 0;
  for (const statement of statements) {
    const { sqlText, params } = buildInsertSql(client.dialect, statement);
    await client.execute(sqlText, params);
    // 源库的运行库选择不会复制，回执只统计实际写入的设置。
    if (statement.table === 'settings') settings++;
  }
  return settings;
}

export async function bootstrapRuntimeDatabaseSchema(input: Pick<NormalizedDatabaseMigrationInput, 'dialect' | 'connectionString' | 'ssl'>): Promise<void> {
  const client = await createClient({
    dialect: input.dialect,
    connectionString: input.connectionString,
    overwrite: true,
    ssl: input.ssl,
  });
  try {
    await ensureRuntimeDatabaseSchema(client);
  } finally {
    await client.close();
  }
}

async function openMigration(input: NormalizedDatabaseMigrationInput) {
  if (isCurrentDatabase(input.dialect, input.connectionString, input.ssl)) {
    throw new DatabaseTargetConflictError(SELF_MIGRATION);
  }
  if (config.dbType !== 'mysql' || input.dialect !== 'mysql') {
    return { snapshot: await toBackupSnapshot(), client: await createClient(input) };
  }

  // 用快照事务和后续写入的同一条目标连接核验，不能另开连接后再按地址重连。
  const client = await createClient(input).catch(() => {
    throw new DatabaseTargetConflictError(UNKNOWN_TARGET);
  });
  try {
    return { snapshot: await toBackupSnapshot(client), client };
  } catch (error) {
    try { await client.close(); } catch { /* 保留原始拒绝原因，不透传驱动错误中的凭据。 */ }
    if (error instanceof DatabaseTargetConflictError) throw error;
    throw new Error('读取当前数据库快照失败，已停止迁移');
  }
}

export async function migrateCurrentDatabase(input: DatabaseMigrationInput): Promise<DatabaseMigrationSummary> {
  const normalized = normalizeMigrationInput(input);
  const { snapshot, client } = await openMigration(normalized);
  let settings: number;

  try {
    await ensureTargetState(client, normalized.overwrite);
    await prepareUpdateCenterDatabaseAttempt({
      dialect: normalized.dialect,
      connectionString: normalized.connectionString,
      dataDir: config.dataDir,
    });
    await ensureRuntimeDatabaseSchema(client);

    await client.begin();
    try {
      // 结构准备期间，其他连接可能已向通过预检的空库写入数据。
      await ensureTargetState(client, normalized.overwrite);
      if (normalized.overwrite) {
        await clearTargetData(client);
      }
      settings = await insertAllRows(client, buildStatements(snapshot));
      if (client.dialect === 'postgres') {
        await advanceRestoredPostgresSequences(migrationTables.map((key) => schema[key]), (statement) => client.execute(statement));
      }
      await client.commit();
    } catch (error) {
      await client.rollback();
      throw error;
    }
  } finally {
    await client.close();
  }

  return {
    dialect: normalized.dialect,
    connection: maskConnectionString(normalized.connectionString),
    overwrite: normalized.overwrite,
    version: snapshot.version,
    timestamp: snapshot.timestamp,
    rows: Object.fromEntries([
      ...migrationTables.map((key) => [key, snapshot.accounts[key]?.length ?? 0]),
      ['settings', settings],
    ]) as DatabaseMigrationSummary['rows'],
  };
}

export async function testDatabaseConnection(input: DatabaseMigrationInput): Promise<{ dialect: MigrationDialect; connection: string }> {
  const normalized = normalizeMigrationInput(input);
  const client = await createClient(normalized);
  try {
    await client.execute('SELECT 1');
  } finally {
    await client.close();
  }

  return {
    dialect: normalized.dialect,
    connection: maskConnectionString(normalized.connectionString),
  };
}

export const __databaseMigrationServiceTestUtils = {
  ensureSchema: ensureRuntimeDatabaseSchema,
  buildStatements,
  serializeColumnValue,
};
