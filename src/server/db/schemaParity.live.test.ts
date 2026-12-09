import { isolateTestTmpdir } from '../test-fixtures/tempDir.js';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import type { SchemaContract } from './schemaContract.js';
import { introspectLiveSchema, materializeFreshSchema } from './schemaIntrospection.js';
import mysql from 'mysql2/promise';
import { and, sql } from 'drizzle-orm';
import { MySqlDialect } from 'drizzle-orm/mysql-core';
import { exactTextMatch } from './textComparison.js';

const dbDir = dirname(fileURLToPath(import.meta.url));
const schemaContractPath = resolve(dbDir, 'generated/schemaContract.json');
const contract = JSON.parse(readFileSync(schemaContractPath, 'utf8')) as SchemaContract;

const skipLiveSchema = process.env.DB_PARITY_SKIP_LIVE_SCHEMA === 'true';
const sqliteParity = !skipLiveSchema && process.env.DB_PARITY_SQLITE !== 'false' ? it : it.skip;
const mysqlParity = process.env.DB_PARITY_MYSQL_URL ? it : it.skip;
const postgresParity = process.env.DB_PARITY_POSTGRES_URL ? it : it.skip;

// Keep external database DDL budgets separate from the default unit-test timeout.
describe('live schema parity', { timeout: 120_000 }, () => {
  sqliteParity('matches the contract for sqlite', async () => {
    isolateTestTmpdir();
    const sqliteUrl = await materializeFreshSchema('sqlite');
    const live = await introspectLiveSchema({ dialect: 'sqlite', connectionString: sqliteUrl });
    expect(live).toEqual(contract);
  });

  mysqlParity('matches the contract for mysql', async () => {
    const mysqlUrl = await materializeFreshSchema('mysql', {
      connectionString: process.env.DB_PARITY_MYSQL_URL!,
    });
    const live = await introspectLiveSchema({ dialect: 'mysql', connectionString: mysqlUrl });
    expect(live).toEqual(contract);
  });

  mysqlParity('rejects case-only and trailing-space credential changes on MySQL', async () => {
    const connection = await mysql.createConnection(process.env.DB_PARITY_MYSQL_URL!);
    try {
      await connection.query('CREATE TEMPORARY TABLE credential_cas_probe (access_token varchar(255), extra_config text) CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci');
      const before = { accessToken: 'token', extraConfig: '{"refreshToken":"secret"}' };
      for (const changed of [
        { ...before, accessToken: 'Token' },
        { ...before, accessToken: 'token ' },
        { ...before, extraConfig: '{"refreshToken":"Secret"}' },
        before,
      ]) {
        await connection.query('DELETE FROM credential_cas_probe');
        await connection.execute('INSERT INTO credential_cas_probe VALUES (?, ?)', [changed.accessToken, changed.extraConfig]);
        const [collationMatches] = await connection.execute<mysql.RowDataPacket[]>('SELECT count(*) AS matches_count FROM credential_cas_probe WHERE access_token = ? AND extra_config = ?', [before.accessToken, before.extraConfig]);
        expect(Number(collationMatches[0].matches_count)).toBe(1);
        const condition = and(exactTextMatch(sql`access_token`, before.accessToken, 'mysql'), exactTextMatch(sql`extra_config`, before.extraConfig, 'mysql'));
        const query = new MySqlDialect().sqlToQuery(sql`UPDATE credential_cas_probe SET access_token = 'replacement' WHERE ${condition}`);
        const [result] = await connection.execute<mysql.ResultSetHeader>(query.sql, query.params);
        expect(result.affectedRows).toBe(changed === before ? 1 : 0);
      }
    } finally { await connection.end(); }
  });

  postgresParity('matches the contract for postgres', async () => {
    const postgresUrl = await materializeFreshSchema('postgres', {
      connectionString: process.env.DB_PARITY_POSTGRES_URL!,
    });
    const live = await introspectLiveSchema({ dialect: 'postgres', connectionString: postgresUrl });
    expect(live).toEqual(contract);
  });
});
