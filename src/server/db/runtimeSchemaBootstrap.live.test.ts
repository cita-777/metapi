import { migrateTestDb } from '../test-fixtures/tempDb.js';
import baselineContract from './generated/fixtures/2026-03-14-baseline.schemaContract.json' with { type: 'json' };
import currentContract from './generated/schemaContract.json' with { type: 'json' };
import mysql from 'mysql2/promise';
import pg from 'pg';
import { describe, expect, it } from 'vitest';
import { generateBootstrapSql } from './schemaArtifactGenerator.js';
import { __schemaIntrospectionTestUtils, introspectLiveSchema } from './schemaIntrospection.js';
import { bootstrapRuntimeDatabaseSchema, createRuntimeSchemaClient } from './runtimeSchemaBootstrap.js';
import { buildSchemaContractFromSqliteMigrations } from './schemaContract.js';
import { accounts, oauthRouteUnits } from './schema.js';
import { advanceRestoredPostgresSequences } from './schemaSql.js';

const mysqlRuntime = process.env.DB_PARITY_MYSQL_URL ? it : it.skip;
const postgresRuntime = process.env.DB_PARITY_POSTGRES_URL ? it : it.skip;

async function resetMySqlSchema(connectionString: string): Promise<void> {
  const connection = await mysql.createConnection({ uri: connectionString });
  try {
    await connection.query('SET FOREIGN_KEY_CHECKS = 0');
    const [rows] = await connection.query(`
      SELECT table_name AS table_name
      FROM information_schema.tables
      WHERE table_schema = DATABASE()
        AND table_type = 'BASE TABLE'
    `);
    for (const row of rows as Array<Record<string, unknown>>) {
      const tableName = String(row.table_name || '');
      if (!tableName) continue;
      await connection.query(`DROP TABLE IF EXISTS \`${tableName}\``);
    }
    await connection.query('SET FOREIGN_KEY_CHECKS = 1');
  } finally {
    await connection.end();
  }
}

async function applyMySqlStatements(connectionString: string, statements: string[]): Promise<void> {
  const connection = await mysql.createConnection({ uri: connectionString });
  try {
    for (const statement of statements) {
      await connection.query(statement);
    }
  } finally {
    await connection.end();
  }
}

async function resetPostgresSchema(connectionString: string): Promise<void> {
  const client = new pg.Client({ connectionString });
  await client.connect();
  try {
    const result = await client.query(`
      SELECT tablename
      FROM pg_tables
      WHERE schemaname = current_schema()
      ORDER BY tablename ASC
    `);
    for (const row of result.rows as Array<{ tablename: string }>) {
      await client.query(`DROP TABLE IF EXISTS "${row.tablename}" CASCADE`);
    }
  } finally {
    await client.end();
  }
}

async function applyPostgresStatements(connectionString: string, statements: string[]): Promise<void> {
  const client = new pg.Client({ connectionString });
  await client.connect();
  try {
    for (const statement of statements) {
      await client.query(statement);
    }
  } finally {
    await client.end();
  }
}

// Live reset, DDL and introspection span many database round trips on CI service containers.
describe('runtime schema bootstrap live upgrade path', { timeout: 120_000 }, () => {
  for (const dialect of ['mysql', 'postgres'] as const) {
    const isMysql = dialect === 'mysql';
    const run = isMysql ? mysqlRuntime : postgresRuntime;
    run(`${dialect} 在已有视图的库中首次建表和再次启动都保留视图`, async () => {
      const connectionString = isMysql ? process.env.DB_PARITY_MYSQL_URL! : process.env.DB_PARITY_POSTGRES_URL!;
      const input = { dialect, connectionString };
      await (isMysql ? resetMySqlSchema : resetPostgresSchema)(connectionString);
      const client = await createRuntimeSchemaClient(input);
      try {
        await client.execute('CREATE VIEW test_runtime_status AS SELECT 7 AS probe_id');
        try {
          await bootstrapRuntimeDatabaseSchema(input);
          await bootstrapRuntimeDatabaseSchema(input);
          expect(await introspectLiveSchema(input)).toEqual(currentContract);
          expect(await client.queryScalar('SELECT probe_id FROM test_runtime_status')).toBe(7);
        } finally {
          await client.execute('DROP VIEW test_runtime_status');
        }
      } finally {
        await client.close();
      }
    });

    run(`${dialect} 拒绝复制到已有数据的旧库后列类型未变`, async () => {
      await migrateTestDb();
      const { migrateCurrentDatabase } = await import('../services/databaseMigrationService.js');
      const connectionString = isMysql ? process.env.DB_PARITY_MYSQL_URL! : process.env.DB_PARITY_POSTGRES_URL!;
      const input = { dialect, connectionString, overwrite: false };
      const previous = buildSchemaContractFromSqliteMigrations(undefined, '0036_detached_checkin_owner.sql');
      await (isMysql ? resetMySqlSchema : resetPostgresSchema)(connectionString);
      await (isMysql ? applyMySqlStatements : applyPostgresStatements)(connectionString, [
        ...__schemaIntrospectionTestUtils.splitSqlStatements(generateBootstrapSql(dialect, previous)),
        'INSERT INTO proxy_logs (total_tokens) VALUES (123)',
      ]);
      const before = await introspectLiveSchema(input);
      expect(before.tables.site_day_usage.columns.total_tokens.logicalType).toBe('integer');
      await expect(migrateCurrentDatabase(input)).rejects.toThrow('目标数据库已包含数据');
      expect(await introspectLiveSchema(input)).toEqual(before);
      const client = await createRuntimeSchemaClient(input);
      try {
        expect(await client.queryScalar('SELECT total_tokens FROM proxy_logs')).toBe(123);
      } finally {
        await client.close();
      }
    });

    run(`${dialect} 从 0036 扩容两次，保留旧值、约束、默认值、索引并按 number 读取`, async () => {
      const connectionString = isMysql ? process.env.DB_PARITY_MYSQL_URL! : process.env.DB_PARITY_POSTGRES_URL!;
      const input = { dialect, connectionString };
      const previous = buildSchemaContractFromSqliteMigrations(undefined, '0036_detached_checkin_owner.sql');
      expect(previous.tables.site_day_usage.columns.total_tokens.logicalType).toBe('integer');
      const statements = __schemaIntrospectionTestUtils.splitSqlStatements(generateBootstrapSql(dialect, previous));
      await (isMysql ? resetMySqlSchema : resetPostgresSchema)(connectionString);
      await (isMysql ? applyMySqlStatements : applyPostgresStatements)(connectionString, [
        ...statements,
        'ALTER TABLE site_day_usage ADD CONSTRAINT positive_usage CHECK (total_tokens >= 0 AND total_latency_ms >= 0)',
        "INSERT INTO sites (id, name, platform, url) VALUES (1, 'test', 'new-api', 'https://usage.example.test')",
        "INSERT INTO site_day_usage (site_id, local_day, total_tokens) VALUES (1, '2026-01-01', 2147483647)",
      ]);
      await bootstrapRuntimeDatabaseSchema(input);
      const client = await createRuntimeSchemaClient(input);
      try {
        await client.execute('UPDATE site_day_usage SET total_tokens = total_tokens + 1, total_latency_ms = 4000000000');
        await bootstrapRuntimeDatabaseSchema(input);
        const live = await introspectLiveSchema(input);
        expect(live).toEqual(currentContract);
        expect(live.tables.site_day_usage.columns.total_tokens.logicalType).toBe('bigint');
        const result = await client.execute('SELECT total_tokens, total_latency_ms, (SELECT SUM(total_tokens) FROM site_day_usage) AS tokens FROM site_day_usage');
        const rows = Array.isArray(result) ? result[0] : (result as pg.QueryResult).rows;
        expect(rows).toEqual([{ total_tokens: 2_147_483_648, total_latency_ms: 4_000_000_000, tokens: 2_147_483_648 }]);
        await expect(client.execute('UPDATE site_day_usage SET total_tokens = -1')).rejects.toThrow();
        await expect(client.execute('UPDATE site_day_usage SET total_tokens = NULL')).rejects.toThrow();
        await client.execute("INSERT INTO site_day_usage (site_id, local_day) VALUES (1, '2026-01-02')");
        expect(await client.queryScalar("SELECT total_tokens FROM site_day_usage WHERE local_day = '2026-01-02'")).toBe(0);
        await expect(client.execute('SELECT 9007199254740992 AS total_tokens')).rejects.toThrow(/安全整数/);
      } finally {
        await client.close();
      }
    });
  }

  postgresRuntime('恢复显式主键后可以继续创建账号和 OAuth 路由池，并保留较高的既有序列', async () => {
    const client = new pg.Client({ connectionString: process.env.DB_PARITY_POSTGRES_URL! });
    await client.connect();
    try {
      await client.query('BEGIN');
      await client.query('CREATE TEMP TABLE accounts (id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY)');
      await client.query('CREATE TEMP TABLE oauth_route_units (id INTEGER GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY)');
      await client.query('INSERT INTO accounts (id) VALUES (1), (12)');
      await client.query('INSERT INTO oauth_route_units (id) VALUES (1)');
      await client.query("SELECT setval(pg_get_serial_sequence('oauth_route_units', 'id'), 20, true)");
      await advanceRestoredPostgresSequences([accounts, oauthRouteUnits], (statement) => client.query(statement));
      expect((await client.query('INSERT INTO accounts DEFAULT VALUES RETURNING id')).rows).toEqual([{ id: 13 }]);
      expect((await client.query('INSERT INTO oauth_route_units DEFAULT VALUES RETURNING id')).rows).toEqual([{ id: 21 }]);
    } finally {
      try { await client.query('ROLLBACK'); } finally { await client.end(); }
    }
  });

  mysqlRuntime('upgrades mysql runtime schemas from an older live contract', async () => {
    const connectionString = process.env.DB_PARITY_MYSQL_URL!;
    const baselineStatements = __schemaIntrospectionTestUtils.splitSqlStatements(
      generateBootstrapSql('mysql', baselineContract),
    );

    await resetMySqlSchema(connectionString);
    await applyMySqlStatements(connectionString, baselineStatements);

    await bootstrapRuntimeDatabaseSchema({
      dialect: 'mysql',
      connectionString,
    });

    const live = await introspectLiveSchema({ dialect: 'mysql', connectionString });
    expect(live).toEqual(currentContract);
  });

  postgresRuntime('upgrades postgres runtime schemas from an older live contract', async () => {
    const connectionString = process.env.DB_PARITY_POSTGRES_URL!;
    const baselineStatements = __schemaIntrospectionTestUtils.splitSqlStatements(
      generateBootstrapSql('postgres', baselineContract),
    );

    await resetPostgresSchema(connectionString);
    await applyPostgresStatements(connectionString, baselineStatements);

    await bootstrapRuntimeDatabaseSchema({
      dialect: 'postgres',
      connectionString,
    });

    const live = await introspectLiveSchema({ dialect: 'postgres', connectionString });
    expect(live).toEqual(currentContract);
  });
});
