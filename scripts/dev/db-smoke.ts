import { sql, type SQL } from 'drizzle-orm';
import type { ReadDb } from '../../src/server/db/index.js';

type CliOptions = {
  dbType?: string;
  dbUrl?: string;
};

function parseArgs(argv: string[]): CliOptions {
  const options: CliOptions = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i] || '';
    if (!arg.startsWith('--')) continue;

    const [rawKey, rawValue] = arg.slice(2).split('=', 2);
    const key = rawKey.trim();
    const value = rawValue !== undefined ? rawValue : (argv[i + 1]?.startsWith('--') ? '' : argv[++i] || '');

    if (key === 'db-type') options.dbType = value.trim();
    if (key === 'db-url') options.dbUrl = value.trim();
  }
  return options;
}

async function selectScalar<T>(db: ReadDb, value: SQL<T>) {
  const row = await db.select({ value }).from(sql`(select 1) as probe`).get();
  return row?.value;
}

async function main() {
  const options = parseArgs(process.argv.slice(2));
  if (options.dbType) process.env.DB_TYPE = options.dbType;
  if (options.dbUrl !== undefined) process.env.DB_URL = options.dbUrl;

  const { db, runtimeDbDialect, closeDbConnections } = await import('../../src/server/db/index.js');

  try {
    console.log(`[db-smoke] start dbType=${runtimeDbDialect}`);
    const ping = (client: ReadDb) => selectScalar(client, sql<number>`1`);
    const pingScalar = await ping(db);
    if (Number(pingScalar) !== 1) {
      throw new Error(`unexpected ping result: ${JSON.stringify(pingScalar)}`);
    }
    console.log('[db-smoke] ping ok');

    const txScalar = await db.transaction(ping);
    if (Number(txScalar) !== 1) {
      throw new Error(`unexpected transaction ping result: ${JSON.stringify(txScalar)}`);
    }
    console.log('[db-smoke] transaction ok');

    const version = await selectScalar(db, runtimeDbDialect === 'sqlite'
      ? sql<string>`sqlite_version()`
      : sql<string>`version()`);
    if (typeof version !== 'string' || version.trim().length === 0) {
      throw new Error(`failed to read server version: ${JSON.stringify(version)}`);
    }
    console.log(`[db-smoke] version=${version.slice(0, 120)}`);

    console.log('[db-smoke] success');
  } finally {
    await closeDbConnections();
  }
}

main().catch((error) => {
  console.error('[db-smoke] failed');
  console.error(error instanceof Error ? error.message : error);
  process.exit(1);
});
