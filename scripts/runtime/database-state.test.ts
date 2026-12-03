import { mkdtemp, mkdir, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { describe, expect, it } from 'vitest';
import { databaseFloorPath, readDatabaseHighWater, recordDatabaseAttempt } from './database-state.mjs';
import { canRunDatabaseContract } from './update-contract.mjs';

describe('database floor outside the runtime volume', () => {
  it('normalizes database aliases consistently with the application configuration', () => {
    const env = { DB_TYPE: 'postgres', DB_URL: 'postgres://user:secret@localhost/one', DATA_DIR: tmpdir() };
    expect(databaseFloorPath({ ...env, DB_TYPE: ' PostgreSQL ', DB_URL: 'postgresql://user:rotated@localhost/one' }))
      .toBe(databaseFloorPath(env));
    expect(databaseFloorPath({ DB_TYPE: ' SQLite ', DB_URL: 'sqlite:// ./data/hub.db' }))
      .toBe(databaseFloorPath({ DB_TYPE: 'sqlite', DB_URL: './data/hub.db' }));
  });
  it('keeps the attempted schema after runtime loss and binds it to the database identity', async () => {
    const root = await mkdtemp(join(tmpdir(), 'database-floor-'));
    const runtime = join(root, 'runtime'); const env = { DB_TYPE: 'sqlite', DB_URL: join(root, 'data', 'one.db') };
    const previous = { schemaFingerprint: 'a'.repeat(64), migrations: [] };
    const next = { schemaFingerprint: 'b'.repeat(64), migrations: [{ id: 'new', hash: 'c'.repeat(64) }] };
    try {
      await mkdir(runtime);
      recordDatabaseAttempt(runtime, { version: '1.5.0', databaseCompatibility: next }, 'migration-started', env);
      await rm(runtime, { recursive: true }); await mkdir(runtime);
      const high = readDatabaseHighWater(runtime, env);
      expect(high).toEqual(next); expect(canRunDatabaseContract(previous, high)).toBe(false);
      expect(readDatabaseHighWater(runtime, { ...env, DB_URL: join(root, 'data', 'two.db') })).toBeNull();
      const first = databaseFloorPath({ DB_TYPE: 'postgres', DB_URL: 'postgres://user:secret@localhost/one', DATA_DIR: root });
      expect(first).not.toContain('secret');
      expect(databaseFloorPath({ DB_TYPE: 'postgres', DB_URL: 'postgres://user:rotated@localhost/one', DATA_DIR: root })).toBe(first);
    } finally { await rm(root, { recursive: true, force: true }); }
  });
});
