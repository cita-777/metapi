import Database from 'better-sqlite3';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { sql } from 'drizzle-orm';
import { afterAll, beforeAll, expect, it, vi } from 'vitest';
import { recordDatabaseAttempt } from '../../../scripts/runtime/database-state.mjs';

let root: string;
let database: typeof import('./index.js');
beforeAll(async () => {
  root = mkdtempSync(join(tmpdir(), 'metapi-database-guard-'));
  vi.stubEnv('DATA_DIR', root);
  vi.stubEnv('DB_TYPE', 'sqlite');
  vi.stubEnv('DB_URL', join(root, 'original.db'));
  database = await import('./index.js');
});
afterAll(async () => {
  await database?.closeDbConnections();
  vi.unstubAllEnvs();
  if (root) rmSync(root, { recursive: true, force: true });
});

it('blocks a saved database target before opening its connection or applying legacy DDL', async () => {
  const target = join(root, 'target.db');
  const original = new Database(target);
  original.exec('CREATE TABLE sentinel (value TEXT)');
  original.close();
  const runtime = join(root, 'runtime');
  const release = join(root, 'release');
  mkdirSync(runtime); mkdirSync(release);
  const current = { schemaFingerprint: 'a'.repeat(64), migrations: [] };
  const future = { schemaFingerprint: 'b'.repeat(64), migrations: [{ id: 'future', hash: 'c'.repeat(64) }] };
  writeFileSync(join(release, 'release.json'), JSON.stringify({ version: '1.4.0', databaseCompatibility: current }));
  recordDatabaseAttempt(runtime, { version: '1.5.0', databaseCompatibility: future }, 'migration-started', { DB_TYPE: 'sqlite', DB_URL: target, DATA_DIR: root });
  vi.stubEnv('METAPI_RELEASE_ROOT', release);
  vi.stubEnv('UPDATE_CENTER_RUNTIME_DIR', runtime);
  await expect(database.switchRuntimeDatabase('sqlite', target)).rejects.toThrow('DATABASE_INCOMPATIBLE');
  const inspected = new Database(target, { readonly: true });
  try {
    expect(inspected.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all()).toEqual([{ name: 'sentinel' }]);
  } finally { inspected.close(); }
  expect(await database.db.get(sql`SELECT 1 AS alive`)).toEqual([1]);
});
