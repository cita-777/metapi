import 'dotenv/config';
import { parseArgs } from 'node:util';
import { sql, type SQL } from 'drizzle-orm';
import type { ReadDb } from '../../src/server/db/index.js';

// 只输出本脚本的诊断。驱动和命令行解析器的原始错误可能包含连接串或本地路径。
class SmokeFailure extends Error {}

async function selectScalar<T>(db: ReadDb, value: SQL<T>) {
  const row = await db.select({ value }).from(sql`(select 1) as probe`).get();
  return row?.value;
}

async function main() {
  const { values } = parseArgs({
    options: { 'db-type': { type: 'string' }, 'db-url': { type: 'string' } },
  });
  const type = (values['db-type'] ?? process.env.DB_TYPE ?? 'sqlite').trim().toLowerCase();
  if (!['sqlite', 'mysql', 'postgres', 'postgresql'].includes(type)) {
    throw new SmokeFailure('DB_TYPE must be sqlite, mysql, postgres or postgresql');
  }
  process.env.DB_TYPE = type;
  if (values['db-url'] !== undefined) {
    const url = values['db-url'].trim();
    if (!url) throw new SmokeFailure('--db-url requires a database URL or SQLite path');
    process.env.DB_URL = url;
  }

  const { db, runtimeDbDialect, closeDbConnections } = await import('../../src/server/db/index.js');

  try {
    console.log(`[db-smoke] start dbType=${runtimeDbDialect}`);
    const ping = (client: ReadDb) => selectScalar(client, sql<number>`1`);
    const pingScalar = await ping(db);
    if (Number(pingScalar) !== 1) {
      throw new SmokeFailure('unexpected ping result');
    }
    console.log('[db-smoke] ping ok');

    const txScalar = await db.transaction(ping);
    if (Number(txScalar) !== 1) {
      throw new SmokeFailure('unexpected transaction ping result');
    }
    console.log('[db-smoke] transaction ok');

    const version = await selectScalar(db, runtimeDbDialect === 'sqlite'
      ? sql<string>`sqlite_version()`
      : sql<string>`version()`);
    if (typeof version !== 'string' || version.trim().length === 0) {
      throw new SmokeFailure('failed to read server version');
    }
    console.log(`[db-smoke] version=${version.slice(0, 120)}`);

    console.log('[db-smoke] success');
  } finally {
    await closeDbConnections();
  }
}

main().catch((error: unknown) => {
  const code = error instanceof Error && 'code' in error ? error.code : undefined;
  const diagnostic = typeof code === 'string' && /^[A-Z0-9_]+$/.test(code) ? code : 'check DB_TYPE and DB_URL';
  console.error('[db-smoke] failed', error instanceof SmokeFailure ? error.message : diagnostic);
  process.exitCode = 1;
});
