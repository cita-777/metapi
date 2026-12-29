import { resolveRuntimeSqlitePath } from '../../../scripts/runtime/database-state.mjs';
import { prepareUpdateCenterDatabaseAttempt } from '../services/updateCenterDatabaseCompatibility.js';
import { createSqliteQueryQueue } from './sqliteQueryQueue.js';
import { registerProxyLogSearch } from './proxyLogSearch.js';
import { decodeSqliteIntegers } from './usageInteger.js';
import Database from 'better-sqlite3';
import mysql from 'mysql2/promise';
import pg from 'pg';
import { sql, type SQL } from 'drizzle-orm';
import { isNonNullObject } from '../shared/values.js';
import type { BaseSQLiteDatabase } from 'drizzle-orm/sqlite-core';
import { drizzle as drizzleSqliteProxy } from 'drizzle-orm/sqlite-proxy';
import { drizzle as drizzleMysqlProxy } from 'drizzle-orm/mysql-proxy';
import { drizzle as drizzlePgProxy } from 'drizzle-orm/pg-proxy';
import * as schema from './schema.js';
import { buildMysqlConnectionOptions, buildPostgresConnectionOptions } from './databaseConnectionOptions.js';
import {
  installPostgresJsonTextParsers,
  resetPostgresJsonTextParsersInstallStateForTests,
} from './postgresJsonTextParsers.js';
import { ensureLegacySchemaCompatibility, executeLegacyCompatSync } from './legacySchemaCompat.js';
import { SITE_COLUMN_COMPATIBILITY_SPECS } from './siteSchemaCompatibility.js';
import { ROUTE_GROUPING_COLUMN_COMPATIBILITY_SPECS, ROUTE_GROUPING_TABLE_COMPATIBILITY_SPECS } from './routeGroupingSchemaCompatibility.js';
import { PROXY_FILE_TABLE_COMPATIBILITY_SPECS, PROXY_FILE_INDEX_COMPATIBILITY_SPECS } from './proxyFileSchemaCompatibility.js';
import { ACCOUNT_TOKEN_COLUMN_COMPATIBILITY_SPECS } from './accountTokenSchemaCompatibility.js';
import { config } from '../config.js';
import { ensureRuntimeDatabaseReady } from '../runtimeDatabaseBootstrap.js';
import { mkdirSync } from 'fs';
import { dirname } from 'path';
import { AsyncLocalStorage } from 'node:async_hooks';

export type RuntimeDbDialect = 'sqlite' | 'mysql' | 'postgres';
type SqlMethod = 'all' | 'get' | 'run' | 'values' | 'execute';

const TABLES_WITH_NUMERIC_ID = new Set([
  'sites',
  'accounts',
  'account_tokens',
  'checkin_logs',
  'model_availability',
  'token_model_availability',
  'token_routes',
  'route_group_sources',
  'route_channels',
  'oauth_route_units',
  'oauth_route_unit_members',
  'proxy_logs',
  'proxy_debug_traces',
  'proxy_debug_attempts',
  'proxy_video_tasks',
  'proxy_files',
  'downstream_api_keys',
  'site_announcements',
  'events',
]);

export let runtimeDbDialect: RuntimeDbDialect = config.dbType;

let sqliteConnection: Database.Database | null = null;
let mysqlPool: mysql.Pool | null = null;
let pgPool: pg.Pool | null = null;
let hasDownstreamKeyColumn: boolean | undefined;

function buildMysqlPoolOptions(
  connectionString = config.dbUrl,
  sslEnabled = config.dbSsl,
): mysql.PoolOptions {
  return {
    ...buildMysqlConnectionOptions(connectionString, sslEnabled),
    jsonStrings: true,
  };
}

function buildPostgresPoolOptions(
  connectionString = config.dbUrl,
  sslEnabled = config.dbSsl,
): pg.PoolConfig {
  return buildPostgresConnectionOptions(connectionString, sslEnabled);
}

function resolveSqlitePath(): string {
  const raw = config.dbUrl.trim();
  return resolveRuntimeSqlitePath(raw, config.dataDir);
}

function requireSqliteConnection(): Database.Database {
  if (!sqliteConnection) {
    throw new Error('SQLite connection is not initialized');
  }
  return sqliteConnection;
}

function tableExists(table: string): boolean {
  const sqlite = requireSqliteConnection();
  const row = sqlite.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = ? LIMIT 1")
    .get(table) as { name?: string } | undefined;
  return !!row?.name;
}

function tableColumnExists(table: string, column: string): boolean {
  const sqlite = requireSqliteConnection();
  const rows = sqlite.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name?: string }>;
  return rows.some((row) => row.name === column);
}

function execSqliteStatement(sqlText: string): void {
  requireSqliteConnection().exec(sqlText);
}

function execSqliteLegacyCompat(sqlText: string): void {
  executeLegacyCompatSync(execSqliteStatement, sqlText);
}

function ensureTokenManagementSchema() {
  if (!tableExists('accounts') || !tableExists('route_channels')) {
    return;
  }
  execSqliteLegacyCompat(`
    CREATE TABLE IF NOT EXISTS account_tokens (
      id integer PRIMARY KEY AUTOINCREMENT NOT NULL,
      account_id integer NOT NULL,
      name text NOT NULL,
      token text NOT NULL,
      token_group text,
      value_status text NOT NULL DEFAULT 'ready',
      source text DEFAULT 'manual',
      enabled integer DEFAULT true,
      is_default integer DEFAULT false,
      created_at text DEFAULT (datetime('now')),
      updated_at text DEFAULT (datetime('now')),
      FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE cascade
    );
  `);
  if (!tableColumnExists('route_channels', 'token_id')) {
    execSqliteLegacyCompat('ALTER TABLE route_channels ADD COLUMN token_id integer;');
  }

  for (const spec of ACCOUNT_TOKEN_COLUMN_COMPATIBILITY_SPECS) {
    if (!tableColumnExists(spec.table, spec.column)) execSqliteLegacyCompat(spec.addSql.sqlite);
  }

  execSqliteStatement(`
    INSERT INTO account_tokens (account_id, name, token, source, enabled, is_default, created_at, updated_at)
    SELECT
      a.id,
      'default',
      a.api_token,
      'legacy',
      true,
      true,
      datetime('now'),
      datetime('now')
    FROM accounts AS a
    WHERE
      a.api_token IS NOT NULL
      AND trim(a.api_token) <> ''
      AND a.access_token IS NOT NULL
      AND trim(a.access_token) <> ''
      AND NOT EXISTS (
        SELECT 1 FROM account_tokens AS t
        WHERE t.account_id = a.id
        AND t.token = a.api_token
      );
  `);

  execSqliteLegacyCompat(`
    CREATE TABLE IF NOT EXISTS token_model_availability (
      id integer PRIMARY KEY AUTOINCREMENT NOT NULL,
      token_id integer NOT NULL,
      model_name text NOT NULL,
      available integer,
      latency_ms integer,
      checked_at text DEFAULT (datetime('now')),
      FOREIGN KEY (token_id) REFERENCES account_tokens(id) ON DELETE cascade
    );
  `);

  execSqliteLegacyCompat(`
    CREATE UNIQUE INDEX IF NOT EXISTS token_model_availability_token_model_unique
    ON token_model_availability(token_id, model_name);
  `);
}

function ensureProxyVideoTaskSchema() {
  execSqliteLegacyCompat(`
    CREATE TABLE IF NOT EXISTS proxy_video_tasks (
      id integer PRIMARY KEY AUTOINCREMENT NOT NULL,
      public_id text NOT NULL,
      upstream_video_id text NOT NULL,
      site_url text NOT NULL,
      token_value text NOT NULL,
      requested_model text,
      actual_model text,
      channel_id integer,
      account_id integer,
      status_snapshot text,
      upstream_response_meta text,
      last_upstream_status integer,
      last_polled_at text,
      created_at text DEFAULT (datetime('now')),
      updated_at text DEFAULT (datetime('now'))
    );
  `);
  if (!tableColumnExists('proxy_video_tasks', 'status_snapshot')) {
    execSqliteLegacyCompat('ALTER TABLE proxy_video_tasks ADD COLUMN status_snapshot text;');
  }
  if (!tableColumnExists('proxy_video_tasks', 'upstream_response_meta')) {
    execSqliteLegacyCompat('ALTER TABLE proxy_video_tasks ADD COLUMN upstream_response_meta text;');
  }
  if (!tableColumnExists('proxy_video_tasks', 'last_upstream_status')) {
    execSqliteLegacyCompat('ALTER TABLE proxy_video_tasks ADD COLUMN last_upstream_status integer;');
  }
  if (!tableColumnExists('proxy_video_tasks', 'last_polled_at')) {
    execSqliteLegacyCompat('ALTER TABLE proxy_video_tasks ADD COLUMN last_polled_at text;');
  }
  execSqliteLegacyCompat(`
    CREATE UNIQUE INDEX IF NOT EXISTS proxy_video_tasks_public_id_unique
    ON proxy_video_tasks(public_id);
  `);
  execSqliteLegacyCompat(`
    CREATE INDEX IF NOT EXISTS proxy_video_tasks_upstream_video_id_idx
    ON proxy_video_tasks(upstream_video_id);
  `);
}

function ensureProxyFileSchema() {
  for (const spec of PROXY_FILE_TABLE_COMPATIBILITY_SPECS) execSqliteLegacyCompat(spec.createSql.sqlite);
  for (const spec of PROXY_FILE_INDEX_COMPATIBILITY_SPECS) execSqliteLegacyCompat(spec.createSql.sqlite);
}

function ensureSiteSchema() {
  if (!tableExists('sites')) {
    return;
  }

  if (!tableColumnExists('sites', 'status')) {
    execSqliteLegacyCompat(`ALTER TABLE sites ADD COLUMN status text DEFAULT 'active';`);
  }

  execSqliteStatement(`
    UPDATE sites
    SET status = lower(trim(status))
    WHERE status IS NOT NULL
      AND lower(trim(status)) IN ('active', 'disabled')
      AND status != lower(trim(status));
  `);

  execSqliteStatement(`
    UPDATE sites
    SET status = 'active'
    WHERE status IS NULL
      OR trim(status) = ''
      OR lower(trim(status)) NOT IN ('active', 'disabled');
  `);

  for (const spec of SITE_COLUMN_COMPATIBILITY_SPECS) {
    if (!tableColumnExists('sites', spec.column)) execSqliteLegacyCompat(spec.addSql.sqlite);
    if (spec.normalizeSql) execSqliteLegacyCompat(spec.normalizeSql.sqlite);
  }
}

function ensureRouteGroupingSchema() {
  if (!tableExists('token_routes') || !tableExists('route_channels')) return;
  for (const spec of ROUTE_GROUPING_COLUMN_COMPATIBILITY_SPECS) {
    if (!tableColumnExists(spec.table, spec.column)) execSqliteLegacyCompat(spec.addSql.sqlite);
  }
  for (const spec of ROUTE_GROUPING_TABLE_COMPATIBILITY_SPECS) {
    for (const statement of spec.createSql.sqlite) execSqliteLegacyCompat(statement);
  }
}

function ensureDownstreamApiKeySchema() {
  execSqliteLegacyCompat(`
    CREATE TABLE IF NOT EXISTS downstream_api_keys (
      id integer PRIMARY KEY AUTOINCREMENT NOT NULL,
      name text NOT NULL,
      key text NOT NULL,
      description text,
      group_name text,
      tags text,
      enabled integer DEFAULT true,
      expires_at text,
      max_cost real,
      used_cost real DEFAULT 0,
      max_requests integer,
      used_requests integer DEFAULT 0,
      supported_models text,
      allowed_route_ids text,
      site_weight_multipliers text,
      last_used_at text,
      created_at text DEFAULT (datetime('now')),
      updated_at text DEFAULT (datetime('now'))
    );
  `);

  execSqliteLegacyCompat(`
    CREATE UNIQUE INDEX IF NOT EXISTS downstream_api_keys_key_unique
    ON downstream_api_keys(key);
  `);
  execSqliteLegacyCompat(`
    CREATE INDEX IF NOT EXISTS downstream_api_keys_name_idx
    ON downstream_api_keys(name);
  `);
  execSqliteLegacyCompat(`
    CREATE INDEX IF NOT EXISTS downstream_api_keys_enabled_idx
    ON downstream_api_keys(enabled);
  `);
  execSqliteLegacyCompat(`
    CREATE INDEX IF NOT EXISTS downstream_api_keys_expires_at_idx
    ON downstream_api_keys(expires_at);
  `);

  if (!tableColumnExists('downstream_api_keys', 'group_name')) {
    execSqliteLegacyCompat('ALTER TABLE downstream_api_keys ADD COLUMN group_name text;');
  }

  if (!tableColumnExists('downstream_api_keys', 'tags')) {
    execSqliteLegacyCompat('ALTER TABLE downstream_api_keys ADD COLUMN tags text;');
  }
}

// SQLite 的 0005 未登记在 journal，部分旧库也可能只执行了后续迁移的一部分。
// MySQL 和 PostgreSQL 由 runtimeSchemaBootstrap 按真实结构与生成契约的差异补齐。
function ensureSqliteProxyLogColumns() {
  const rows = requireSqliteConnection().prepare<[], { name: string }>('PRAGMA table_info(proxy_logs)').all();
  const columns = new Set(rows.map(row => row.name));
  if (!columns.size) return;
  for (const name of ['billing_details', 'client_family', 'client_app_id', 'client_app_name', 'client_confidence']) {
    if (!columns.has(name)) execSqliteLegacyCompat(`ALTER TABLE proxy_logs ADD COLUMN ${name} text;`);
  }
  for (const name of ['client_app_id', 'client_family']) {
    execSqliteLegacyCompat(`CREATE INDEX IF NOT EXISTS proxy_logs_${name}_created_at_idx ON proxy_logs(${name}, created_at);`);
  }
  hasDownstreamKeyColumn = undefined;
}

export async function ensureSqliteCompatibility() {
  if (runtimeDbDialect !== 'sqlite') return;
  await ensureLegacySchemaCompatibility({
    dialect: 'sqlite',
    tableExists: async table => tableExists(table),
    columnExists: async (table, column) => tableColumnExists(table, column),
    execute: async statement => execSqliteStatement(statement),
  });
  if (!tableExists('proxy_logs')) return;
  ensureSqliteProxyLogColumns();
  // 0010 和 0019 有 journal 记录，先让正式迁移执行，避免提前补列改变旧库的迁移起点。
  for (const name of ['downstream_api_key_id', 'is_stream', 'first_byte_latency_ms']) {
    if (!tableColumnExists('proxy_logs', name)) execSqliteLegacyCompat(`ALTER TABLE proxy_logs ADD COLUMN ${name} integer;`);
  }
}

// 旧库缺少归属列时，密钥用量应标为不可用，不能把缺失的数据当成零。
export async function hasProxyLogDownstreamApiKeyIdColumn(): Promise<boolean> {
  if (hasDownstreamKeyColumn !== undefined) return hasDownstreamKeyColumn;
  if (runtimeDbDialect === 'sqlite') {
    hasDownstreamKeyColumn = tableColumnExists('proxy_logs', 'downstream_api_key_id');
    return hasDownstreamKeyColumn;
  }

  const client = activeDb;
  const query = "SELECT 1 FROM information_schema.columns WHERE table_name = 'proxy_logs' AND column_name = 'downstream_api_key_id' AND table_schema = ";
  const rows = runtimeDbDialect === 'mysql'
    ? (await mysqlPool!.query<mysql.RowDataPacket[]>(query + 'DATABASE()'))[0]
    : (await pgPool!.query(query + 'current_schema()')).rows;
  const available = rows.length > 0;
  if (activeDb === client) hasDownstreamKeyColumn = available;
  return available;
}

async function sqliteProxyQuery(sqlite: Database.Database, sqlText: string, params: unknown[], method: SqlMethod) {
  const statement = sqlite.prepare(sqlText);
  if (method === 'run' || method === 'execute') {
    const result = statement.run(...params);
    return {
      rows: [],
      changes: result.changes,
      lastInsertRowid: Number(result.lastInsertRowid),
    };
  }

  statement.raw().safeIntegers();
  if (method === 'get') {
    const row = statement.get(...params) as unknown[] | undefined;
    if (row) decodeSqliteIntegers(row);
    // sqlite-proxy 的 get 在空结果时用 undefined 表示未命中，传 [] 会被当作存在的行。
    return { rows: row as unknown[] };
  }

  const rows = statement.all(...params) as unknown[][];
  for (const row of rows) decodeSqliteIntegers(row);
  return { rows };
}

type MysqlQueryable = mysql.Pool | mysql.PoolConnection;
async function mysqlProxyQuery(executor: MysqlQueryable, sqlText: string, params: unknown[], method: SqlMethod) {
  const queryOptions = {
    sql: sqlText,
    rowsAsArray: method === 'all' || method === 'values',
  };
  const [rows] = await executor.query(queryOptions, params);

  if (Array.isArray(rows)) return { rows };
  return { rows: queryOptions.rowsAsArray ? [] : [rows] };
}

type PgQueryable = pg.Pool | pg.PoolClient;
function parseInsertTableName(sqlText: string): string | null {
  const match = sqlText.match(/insert\s+into\s+"?([a-zA-Z0-9_]+)"?/i);
  return match?.[1]?.toLowerCase() || null;
}

async function pgProxyQuery(executor: PgQueryable, sqlText: string, values: unknown[], method: SqlMethod) {
  const trimmedLower = sqlText.trim().toLowerCase();

  if (method === 'all' || method === 'values') {
    const result = await executor.query({
      text: sqlText,
      values,
      rowMode: 'array',
    });
    return { rows: result.rows };
  }

  if (trimmedLower.startsWith('insert') && method === 'execute') {
    const tableName = parseInsertTableName(sqlText);
    const canReturnId = tableName !== null && TABLES_WITH_NUMERIC_ID.has(tableName) && !trimmedLower.includes(' returning ');
    if (canReturnId) {
      const result = await executor.query({
        text: `${sqlText} returning id`,
        values,
      });
      const insertedId = Number(result.rows[0]?.id ?? 0);
      return {
        rows: [{
          changes: result.rowCount ?? 0,
          lastInsertRowid: Number.isFinite(insertedId) ? insertedId : 0,
        }],
      };
    }
  }

  const result = await executor.query({
    text: sqlText,
    values,
  });

  if (trimmedLower.startsWith('select')) {
    return { rows: result.rows };
  }

  return { rows: [{ changes: result.rowCount ?? 0 }] };
}

function normalizeAllResult(result: unknown): unknown[] {
  if (!Array.isArray(result)) return [];
  const first: unknown = result[0];
  if (first && typeof first === 'object') {
    if ('affectedRows' in first || 'insertId' in first) return [];
    if (result.length === 1 && ('changes' in first || 'rowCount' in first)) return [];
  }
  return result;
}

type RunResult = { changes: number; lastInsertRowid: number };

function normalizeRunResult(result: unknown): RunResult {
  const row: unknown = Array.isArray(result) ? result[0] : result;
  if (isNonNullObject(row)) {
    if ('changes' in row || 'lastInsertRowid' in row) {
      return { changes: Number(row.changes || 0), lastInsertRowid: Number(row.lastInsertRowid || 0) };
    }
    if ('affectedRows' in row || 'insertId' in row) {
      return { changes: Number(row.affectedRows || 0), lastInsertRowid: Number(row.insertId || 0) };
    }
    if (Array.isArray(result) && 'rowCount' in row) {
      return { changes: Number(row.rowCount || 0), lastInsertRowid: 0 };
    }
  }
  return { changes: 0, lastInsertRowid: 0 };
}

const wrappedObjects = new WeakMap<object, unknown>();

function shouldWrapObject(value: unknown): value is object {
  if (!value || typeof value !== 'object') return false;
  // Drizzle query builders are thenable objects (QueryPromise) but are not native Promises.
  // They still need wrapping so we can provide sqlite-style `.all/.get/.run` shims.
  if (value instanceof Promise) return false;
  return true;
}

function wrapQueryLike<T>(value: T): T {
  if (!shouldWrapObject(value)) return value;
  const target = value;
  const cached = wrappedObjects.get(target);
  if (cached) return cached as T;

  const proxy = new Proxy(target as Record<string, unknown>, {
    get(innerTarget, prop, receiver) {
      if (prop === 'then' && typeof innerTarget.then === 'function') {
        return innerTarget.then.bind(innerTarget);
      }

      const original = Reflect.get(innerTarget, prop, receiver);
      if ((prop === 'all' || prop === 'get' || prop === 'run') && typeof original !== 'function') {
        const execute = innerTarget.execute;
        if (typeof execute === 'function') {
          return async (...args: unknown[]) => {
            const result: unknown = await execute.apply(innerTarget, args);
            if (prop === 'run') return normalizeRunResult(result);
            const rows = normalizeAllResult(result);
            return prop === 'get' ? rows[0] ?? undefined : rows;
          };
        }
      }
      if (typeof original !== 'function') {
        return original;
      }

      return (...args: unknown[]) => {
        return wrapQueryLike(original.apply(innerTarget, args));
      };
    },
  });

  wrappedObjects.set(target, proxy);
  return proxy as T;
}

type TransactionOptions = { isolationLevel?: 'repeatable read' };

// 三种驱动在这里统一成异步的 SQLite 查询接口，写入回执由 normalizeRunResult 适配。
type Queries = BaseSQLiteDatabase<'async', RunResult, typeof schema>;
export type ReadDb = Pick<BaseSQLiteDatabase<'async', unknown, typeof schema>, 'select'>;
// 原生 run、all、get 仅用于 SQLite。跨库 SQL 使用查询构造器。
type AppDb = Pick<Queries, 'select' | 'selectDistinct' | 'insert' | 'update' | 'delete' | 'run' | 'all' | 'get'> & {
  transaction<R>(fn: (tx: AppDb) => Promise<R> | R, options?: TransactionOptions): Promise<R>;
};

// 仅供外部数据库的恢复和迁移事务执行原生 SQL。
export function externalSqlExecutor(tx: AppDb) {
  const client = tx as typeof tx & { execute(statement: SQL): Promise<Record<string, unknown>[]> };
  return (statement: string) => client.execute(sql.raw(statement));
}

function wrapDbClient(rawDb: object, customTransaction?: AppDb['transaction']): AppDb {
  return new Proxy(rawDb as Record<string, unknown>, {
    get(target, prop, receiver) {
      if (prop === 'transaction') {
        if (customTransaction) return customTransaction;

        const originalTransaction = target.transaction;
        if (typeof originalTransaction !== 'function') return undefined;
        return async <R>(fn: (tx: AppDb) => Promise<R> | R) => {
          return await (originalTransaction as (handler: (tx: unknown) => Promise<R> | R) => Promise<R>).call(target, async (tx: unknown) => {
            return await fn(wrapDbClient(tx as object));
          });
        };
      }

      const original = Reflect.get(target, prop, receiver);
      if (typeof original !== 'function') {
        return original;
      }

      return (...args: unknown[]) => {
        return wrapQueryLike(original.apply(target, args));
      };
    },
  }) as AppDb;
}

function initSqliteDb() {
  const sqlitePath = resolveSqlitePath();
  if (sqlitePath !== ':memory:') {
    mkdirSync(dirname(sqlitePath), { recursive: true });
  }

  const sqlite = new Database(sqlitePath);
  registerProxyLogSearch(sqlite);
  sqliteConnection = sqlite;
  sqlite.pragma('journal_mode = WAL');
  sqlite.pragma('foreign_keys = ON');

  ensureTokenManagementSchema();
  ensureSiteSchema();
  ensureRouteGroupingSchema();
  ensureDownstreamApiKeySchema();
  ensureSqliteProxyLogColumns();
  ensureProxyVideoTaskSchema();
  ensureProxyFileSchema();

  // 所有事务外查询与顶层事务共用队列，防止其他请求读到未提交数据或被一起回滚。
  const transactionContext = new AsyncLocalStorage<{ active: boolean }>();
  const enqueue = createSqliteQueryQueue();
  const rawDb = drizzleSqliteProxy(
    (sqlText, params, method) => {
      // 已排队的语句和事务始终属于创建这个客户端的连接，不能跟随运行库切换。
      const execute = () => sqliteProxyQuery(sqlite, sqlText, params, method);
      return transactionContext.getStore()?.active ? execute() : enqueue(execute);
    },
    { schema },
  );
  return wrapDbClient(rawDb, operation => {
    return enqueue(() => {
      const context = { active: true };
      return transactionContext.run(context, async () => {
        try { return await rawDb.transaction(async tx => operation(wrapDbClient(tx))); }
        finally { context.active = false; }
      });
    });
  });
}

function initMysqlDb(): AppDb {
  if (!config.dbUrl) {
    throw new Error('DB_URL is required when DB_TYPE=mysql');
  }
  mysqlPool = mysql.createPool(buildMysqlPoolOptions());

  const rawDb = drizzleMysqlProxy(
    (sqlText, params, method) => mysqlProxyQuery(mysqlPool!, sqlText, params, method),
    { schema },
  );

  return wrapDbClient(rawDb, async (fn, options) => {
    const connection = await mysqlPool!.getConnection();
    try {
      if (options?.isolationLevel === 'repeatable read') {
        await connection.query('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ');
      }
      await connection.beginTransaction();
      const txRaw = drizzleMysqlProxy(
        (sqlText, params, method) => mysqlProxyQuery(connection, sqlText, params, method),
        { schema },
      );
      const result = await fn(wrapDbClient(txRaw));
      await connection.commit();
      return result;
    } catch (error) {
      await connection.rollback();
      throw error;
    } finally {
      connection.release();
    }
  });
}

function initPostgresDb(): AppDb {
  if (!config.dbUrl) {
    throw new Error('DB_URL is required when DB_TYPE=postgres');
  }
  installPostgresJsonTextParsers();
  const poolOptions = buildPostgresPoolOptions();
  pgPool = new pg.Pool(poolOptions);

  const rawDb = drizzlePgProxy(
    (sqlText, params, method) => pgProxyQuery(pgPool!, sqlText, params, method),
    { schema },
  );

  return wrapDbClient(rawDb, async (fn, options) => {
    const client = await pgPool!.connect();
    try {
      await client.query(options?.isolationLevel === 'repeatable read' ? 'BEGIN ISOLATION LEVEL REPEATABLE READ' : 'BEGIN');
      const txRaw = drizzlePgProxy(
        (sqlText, params, method) => pgProxyQuery(client, sqlText, params, method),
        { schema },
      );
      const result = await fn(wrapDbClient(txRaw));
      await client.query('COMMIT');
      return result;
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    } finally {
      client.release();
    }
  });
}

function initDb(): AppDb {
  if (runtimeDbDialect === 'mysql') return initMysqlDb();
  if (runtimeDbDialect === 'postgres') return initPostgresDb();
  return initSqliteDb();
}

let activeDb: AppDb = initDb();
let snapshotLifetime = new AbortController();

function cancelReadSnapshots() {
  snapshotLifetime.abort(new Error('数据库已切换'));
}

export const db = new Proxy({} as AppDb, {
  get(_target, prop) {
    return Reflect.get(activeDb, prop);
  },
});
export { schema };

/** 在搜索排队前绑定运行库，切换时同时取消等待者和正在分页的读取。 */
export function readSnapshotSignal(requestSignal?: AbortSignal) {
  return requestSignal ? AbortSignal.any([requestSignal, snapshotLifetime.signal]) : snapshotLifetime.signal;
}

/** 回调只读，所有统计都在回调内创建。内存库遇到并发写入时会丢弃本次结果并重读一次。 */
export async function withReadSnapshot<T>(read: (tx: ReadDb) => Promise<T>): Promise<T> {
  if (runtimeDbDialect !== 'sqlite') {
    return db.transaction(read, { isolationLevel: 'repeatable read' });
  }
  const active = requireSqliteConnection();
  if (active.memory) {
    // :memory: 只有这条连接能写。每批单独排队，前后核对同一连接的累计变更和结构版本。
    // 有变化才用队列内的完整事务重读，持续写入也不会反复重试。
    // 并发写入使首轮结果失效时，为保证一致性，重读会独占共享队列，其他查询需等到重读结束。
    const client = activeDb;
    const version = sql`select total_changes(), schema_version from pragma_schema_version`;
    const [changes, schemaVersion] = await client.get<[number, number]>(version);
    const result = await read(client);
    const [currentChanges, currentVersion] = await client.get<[number, number]>(version);
    if (changes === currentChanges && schemaVersion === currentVersion) return result;
    return client.transaction(read);
  }
  const reader = new Database(active.name, { readonly: true });
  try {
    reader.exec('BEGIN');
    const tx = drizzleSqliteProxy((sqlText, params, method) => {
      if (sqliteConnection !== active) throw new Error('数据库已切换');
      return sqliteProxyQuery(reader, sqlText, params, method);
    }, { schema });
    const result = await read(tx);
    if (sqliteConnection !== active) throw new Error('数据库已切换');
    return result;
  } finally {
    // close 结束只读事务，异常和取消时也立即释放 WAL 快照。
    reader.close();
  }
}

export async function closeDbConnections(): Promise<void> {
  cancelReadSnapshots();
  hasDownstreamKeyColumn = undefined;
  if (mysqlPool) {
    await mysqlPool.end();
    mysqlPool = null;
  }
  if (pgPool) {
    await pgPool.end();
    pgPool = null;
  }
  if (sqliteConnection) {
    sqliteConnection.close();
    sqliteConnection = null;
  }
}

type SqliteHandover = {
  initializeTarget: () => Promise<void>;
  retireSource: (source: typeof db) => Promise<void>;
};

export async function switchRuntimeDatabase(
  nextDialect: RuntimeDbDialect, nextDbUrl: string, nextDbSsl?: boolean, handover?: SqliteHandover,
): Promise<void> {
  await prepareUpdateCenterDatabaseAttempt({ dialect: nextDialect, connectionString: nextDbUrl, dataDir: config.dataDir });
  const previousDialect = runtimeDbDialect;
  const previousDbUrl = config.dbUrl;
  const previousConfigDialect = config.dbType;
  const previousDbSsl = config.dbSsl;

  // 跨库重置只会从 SQLite 切出。保留原客户端及其队列，目标初始化失败时直接交还原连接。
  const source = handover && { sqlite: requireSqliteConnection(), client: activeDb };
  if (source) {
    hasDownstreamKeyColumn = undefined;
    sqliteConnection = null;
  } else {
    await closeDbConnections();
  }

  runtimeDbDialect = nextDialect;
  config.dbType = nextDialect;
  config.dbUrl = nextDbUrl;
  if (nextDbSsl !== undefined) {
    config.dbSsl = nextDbSsl;
  }

  // 切库时可能保留原连接以便回退。旧搜索仍须取消，初始化中的客户端也不能接收搜索。
  cancelReadSnapshots();
  try {
    activeDb = initDb();
    await ensureRuntimeDatabaseReady({
      dialect: nextDialect,
      connectionString: nextDbUrl,
      ssl: config.dbSsl,
    });
    await ensureSqliteCompatibility();
    await handover?.initializeTarget();
  } catch (error) {
    try {
      await closeDbConnections();
    } finally {
      runtimeDbDialect = previousDialect;
      config.dbType = previousConfigDialect;
      config.dbUrl = previousDbUrl;
      config.dbSsl = previousDbSsl;
      if (source) {
        sqliteConnection = source.sqlite;
        activeDb = source.client;
      } else {
        activeDb = initDb();
      }
    }
    throw error;
  } finally {
    // 目标库就绪或原库恢复后才接受新搜索，即使恢复时复用了原连接。
    if (sqliteConnection || mysqlPool || pgPool) snapshotLifetime = new AbortController();
  }

  // 初始化一旦提交，原库清理失败也不能把它重新设为运行库。
  if (handover && source) {
    try { await handover.retireSource(source.client); }
    finally { source.sqlite.close(); }
  }
}

export const __dbProxyTestUtils = {
  wrapQueryLike,
  shouldWrapObject,
  pgProxyQuery,
  resolveSqlitePath,
  buildMysqlPoolOptions,
  buildPostgresPoolOptions,
  installPostgresJsonTextParsers,
  ensurePostgresJsonTextParsers: installPostgresJsonTextParsers,
  resetPostgresJsonTextParsersInstallStateForTests,
  pg,
};
