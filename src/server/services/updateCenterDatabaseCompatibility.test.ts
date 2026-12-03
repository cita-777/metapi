import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { config } from '../config.js';
import { databaseFloorPath, readDatabaseHighWaterAsync } from '../../../scripts/runtime/database-state.mjs';
import { prepareUpdateCenterDatabaseAttempt } from './updateCenterDatabaseCompatibility.js';

afterEach(() => vi.unstubAllEnvs());
describe('selected database startup contract', () => {
  it('records and guards the actual PostgreSQL override while the environment still selects SQLite', async () => {
    const root = await mkdtemp(join(tmpdir(), 'database-override-'));
    const runtime = join(root, 'runtime'); const release = join(root, 'release'); const dataDir = join(root, 'data');
    const previous = { schemaFingerprint: 'a'.repeat(64), migrations: [] };
    const next = { schemaFingerprint: 'b'.repeat(64), migrations: [{ id: 'next', hash: 'c'.repeat(64) }] };
    const postgres = { DB_TYPE: 'postgres', DB_URL: 'postgres://fixture:fixture@localhost:5432/override_test', DATA_DIR: dataDir };
    try {
      await mkdir(release); await mkdir(runtime);
      vi.stubEnv('METAPI_RELEASE_ROOT', release); vi.stubEnv('UPDATE_CENTER_RUNTIME_DIR', runtime);
      vi.stubEnv('DB_TYPE', 'sqlite'); vi.stubEnv('DB_URL', ''); vi.stubEnv('DATA_DIR', dataDir);
      await writeFile(join(release, 'release.json'), JSON.stringify({ version: '1.5.0', databaseCompatibility: next }));
      await prepareUpdateCenterDatabaseAttempt({ dialect: 'postgres', connectionString: postgres.DB_URL, dataDir });
      expect(await readDatabaseHighWaterAsync(runtime, postgres)).toEqual(next);
      expect(await readDatabaseHighWaterAsync(runtime, { DB_TYPE: 'sqlite', DATA_DIR: dataDir })).toBeNull();
      const persisted = JSON.parse(await readFile(databaseFloorPath(postgres)!, 'utf8'));
      expect(persisted).toMatchObject({ databaseCompatibility: next, phase: 'server-bootstrap' });
      expect(JSON.stringify(persisted)).not.toContain('postgres://');
      await writeFile(join(release, 'release.json'), JSON.stringify({ version: '1.4.0', databaseCompatibility: previous }));
      await expect(prepareUpdateCenterDatabaseAttempt({ dialect: 'postgres', connectionString: 'postgres://fixture:rotated@localhost/override_test', dataDir }))
        .rejects.toThrow('DATABASE_INCOMPATIBLE');
      expect(config.dbType).toBeDefined();
    } finally { await rm(root, { recursive: true, force: true }); }
  });
});
