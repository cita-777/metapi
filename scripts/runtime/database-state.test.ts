import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { describe, expect, it } from 'vitest';
import { databaseFloorPath, readDatabaseHighWater, readDatabaseHighWaterAsync, recordDatabaseAttempt, recordDatabaseAttemptAsync, resolveRuntimeSqlitePath } from './database-state.mjs';
import { canRunDatabaseContract } from './update-contract.mjs';

describe('database floor outside the runtime volume', () => {
  it('normalizes database aliases consistently with the application configuration', () => {
    const env = { DB_TYPE: 'postgres', DB_URL: 'postgres://user:secret@localhost/one', DATA_DIR: tmpdir() };
    expect(databaseFloorPath({ ...env, DB_TYPE: ' PostgreSQL ', DB_URL: 'postgresql://user:rotated@localhost/one' }))
      .toBe(databaseFloorPath(env));
    expect(databaseFloorPath({ DB_TYPE: ' SQLite ', DB_URL: 'sqlite:// ./data/hub.db' }))
      .toBe(databaseFloorPath({ DB_TYPE: 'sqlite', DB_URL: './data/hub.db' }));
  });
  it.each([
    ['postgres', '8a37f3b6e3b6305ee34ea8c2a6206034c3dd9474343e7c5347ed9c93e583e746', 'dea1703a4724da82911e318e033116b3d441a815a345c5dadf4322437cca8ad1'],
    ['mysql', '7cb3f68ca9b116e25214296ce6bdbca205566cd6f2ef819795f8ffe91ba6bb00', '73cda13ebfec574c5733fe63f5a589c0599cbc7a81998c17894b868630f43896'],
  ])('%s 编码库名保留已发布的主身份，仍读取显式默认端口的历史高水位', async (dialect, primary, legacy) => {
    const root = await mkdtemp(join(tmpdir(), 'database-encoded-'));
    const runtime = join(root, 'runtime');
    const env = { DB_TYPE: dialect, DB_URL: `${dialect}://app@localhost/%6Detapi`, DATA_DIR: root };
    const previous = { schemaFingerprint: 'a'.repeat(64), migrations: [] };
    const current = { schemaFingerprint: 'b'.repeat(64), migrations: [{ id: 'new', hash: 'c'.repeat(64) }] };
    try {
      const path = join(root, `.metapi-database-floor-${primary}.json`);
      expect(databaseFloorPath(env)).toBe(path);
      await writeFile(join(root, `.metapi-database-floor-${legacy}.json`), JSON.stringify({
        databaseIdentity: legacy, databaseCompatibility: current,
      }));
      expect(readDatabaseHighWater(runtime, env)).toEqual(current);
      expect(await readDatabaseHighWaterAsync(runtime, env)).toEqual(current);
      expect(() => recordDatabaseAttempt(runtime, { version: '1.0.0', databaseCompatibility: previous }, 'start', env))
        .toThrow('DATABASE_INCOMPATIBLE');
      await recordDatabaseAttemptAsync(runtime, { version: '1.1.0', databaseCompatibility: current }, 'start', env);
      expect(JSON.parse(await readFile(path, 'utf8'))).toMatchObject({ databaseIdentity: primary, databaseCompatibility: current });
    } finally { await rm(root, { recursive: true, force: true }); }
  });
  it('keeps the attempted schema after runtime loss and binds it to the database identity', async () => {
    const root = await mkdtemp(join(tmpdir(), 'database-floor-'));
    const runtime = join(root, 'runtime'); const env = { DB_TYPE: 'sqlite', DB_URL: join(root, 'data', 'one.db') };
    const previous = { schemaFingerprint: 'a'.repeat(64), migrations: [] };
    const next = { schemaFingerprint: 'b'.repeat(64), migrations: [{ id: 'new', hash: 'c'.repeat(64) }] };
    try {
      await mkdir(runtime);
      recordDatabaseAttempt(runtime, { version: '1.5.0', databaseCompatibility: next }, 'migration-started', env);
      expect(readDatabaseHighWater(runtime, { ...env, DB_URL: join(root, 'data', 'two.db') })).toBeNull();
      await rm(runtime, { recursive: true }); await mkdir(runtime);
      const high = readDatabaseHighWater(runtime, env);
      expect(high).toEqual(next); expect(canRunDatabaseContract(previous, high)).toBe(false);
      expect(readDatabaseHighWater(runtime, { ...env, DB_URL: join(root, 'data', 'two.db') })).toBeNull();
      const first = databaseFloorPath({ DB_TYPE: 'postgres', DB_URL: 'postgres://user:secret@localhost/one', DATA_DIR: root });
      expect(first).not.toContain('secret');
      expect(databaseFloorPath({ DB_TYPE: 'postgres', DB_URL: 'postgres://user:rotated@localhost/one', DATA_DIR: root })).toBe(first);
    } finally { await rm(root, { recursive: true, force: true }); }
  });
  it.each(['postgres', 'mysql'])('retains the floor when %s default port syntax changes and rejects distinct ports', async (dialect) => {
    const root = await mkdtemp(join(tmpdir(), 'database-port-'));
    const runtime = join(root, 'runtime'); const port = dialect === 'postgres' ? 5432 : 3306;
    const env = { DB_TYPE: dialect, DB_URL: `${dialect}://user:secret@localhost/one`, DATA_DIR: root };
    const next = { schemaFingerprint: 'b'.repeat(64), migrations: [{ id: 'new', hash: 'c'.repeat(64) }] };
    try {
      await recordDatabaseAttemptAsync(runtime, { version: '1.5.0', databaseCompatibility: next }, 'started', env);
      const explicit = { ...env, DB_URL: `${dialect}://different:rotated@localhost:${port}/one` };
      expect(databaseFloorPath(explicit)).toBe(databaseFloorPath(env));
      expect(await readDatabaseHighWaterAsync(runtime, explicit)).toEqual(next);
      expect(await readDatabaseHighWaterAsync(runtime, { ...env, DB_URL: `${dialect}://user:secret@localhost:${port + 1}/one` })).toBeNull();
      await rm(runtime, { recursive: true });
      expect(await readDatabaseHighWaterAsync(runtime, explicit)).toEqual(next);
      if (dialect === 'postgres') {
        expect(databaseFloorPath({ ...env, PGPORT: '5433' })).toBe(databaseFloorPath({ ...env, DB_URL: 'postgres://user:secret@localhost:5433/one' }));
        expect(databaseFloorPath({ ...env, PGPORT: '5433' })).not.toBe(databaseFloorPath(env));
        expect(await readDatabaseHighWaterAsync(runtime, { ...env, PGPORT: '5433' })).toBeNull();
      }
    } finally { await rm(root, { recursive: true, force: true }); }
  });
  it('does not persist or inherit a durable contract for an in-memory SQLite database', async () => {
    const root = await mkdtemp(join(tmpdir(), 'database-memory-')); const runtime = join(root, 'runtime');
    const env = { DB_TYPE: 'sqlite', DB_URL: ':memory:', DATA_DIR: root };
    const contract = { schemaFingerprint: 'a'.repeat(64), migrations: [] };
    try {
      await recordDatabaseAttemptAsync(runtime, { version: '1.4.0', databaseCompatibility: contract }, 'started', env);
      recordDatabaseAttempt(runtime, { version: '1.4.0', databaseCompatibility: contract }, 'started', env);
      expect(await readDatabaseHighWaterAsync(runtime, env)).toBeNull();
      expect(readDatabaseHighWater(runtime, { ...env, DB_URL: join(root, 'hub.db') })).toBeNull();
      await expect(readFile(join(runtime, 'database-state.json'))).rejects.toMatchObject({ code: 'ENOENT' });
      await mkdir(runtime);
      await writeFile(join(runtime, 'database-state.json'), '{corrupt durable record');
      expect(readDatabaseHighWater(runtime, env)).toBeNull();
      expect(await readDatabaseHighWaterAsync(runtime, env)).toBeNull();
    } finally { await rm(root, { recursive: true, force: true }); }
  });
  it.each(['mysql', 'postgres', 'PostgreSQL', 'https', 'sqlite://mysql'])(
    'SQLite 路径和升级记录都拒绝 %s 地址，错误不包含输入', (scheme) => {
      const url = `${scheme}://user:private-fixture@127.0.0.1:1/sample`;
      const error = 'SQLite 连接串不能是网络 URL，请先选择 MySQL 或 PostgreSQL';
      expect(() => resolveRuntimeSqlitePath(url, '/unused')).toThrow(new Error(error));
      expect(() => databaseFloorPath({ DB_TYPE: 'sqlite', DB_URL: url })).toThrow(new Error(error));
    },
  );

  it('文件地址无效时不回显凭据或原始路径', () => {
    for (const url of ['file://user:private-fixture@127.0.0.1/data', 'file:///private-fixture%XX']) {
      expect(() => resolveRuntimeSqlitePath(url, '/unused')).toThrow(new Error('SQLite 文件地址无效'));
    }
  });

  it('resolves the same SQLite file URL decoding used by application and migrations', () => {
    expect(resolveRuntimeSqlitePath('file:///tmp/fixture%20db%2Fhub.db', '/unused')).toBe('/tmp/fixture db/hub.db');
    expect(resolveRuntimeSqlitePath('sqlite:// ./data/hub.db', '/unused', '/app')).toBe('/app/data/hub.db');
    expect(resolveRuntimeSqlitePath('', './data', '/app')).toBe('/app/data/hub.db');
    expect(resolveRuntimeSqlitePath('', '', '/app')).toBe('/app/data/hub.db');
    expect(resolveRuntimeSqlitePath(':memory:', './data')).toBe(':memory:');
  });

});
