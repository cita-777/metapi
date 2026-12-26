import { dataDir, migrateTestDb } from '../test-fixtures/tempDb.js';
import { createTempDir } from '../test-fixtures/tempDir.js';
import Database from 'better-sqlite3';
import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { afterEach, beforeAll, beforeEach, expect, it, vi } from 'vitest';
import {
  databaseFloorPath, readDatabaseHighWater, readDatabaseHighWaterAsync, recordDatabaseAttempt,
} from '../../../scripts/runtime/database-state.mjs';
import * as bootstrap from '../db/runtimeSchemaBootstrap.js';
import { resolveGeneratedSchemaContractPath } from '../db/schemaContract.js';
import { loadUpdateCenterDatabaseHighWater } from './updateCenterDatabaseCompatibility.js';

const previous = { schemaFingerprint: 'a'.repeat(64), migrations: [] };
const current = { schemaFingerprint: 'b'.repeat(64), migrations: [{ id: 'next', hash: 'c'.repeat(64) }] };
const settings = 'CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT)';
const sourceEnv = { DB_TYPE: 'sqlite', DB_URL: '', DATA_DIR: dataDir };
let migrateCurrentDatabase: typeof import('./databaseMigrationService.js').migrateCurrentDatabase;

beforeAll(async () => {
  const { db, schema } = await migrateTestDb();
  await db.insert(schema.settings).values({ key: 'fixture', value: '42' }).run();
  ({ migrateCurrentDatabase } = await import('./databaseMigrationService.js'));
});

beforeEach(() => {
  vi.stubEnv('METAPI_RELEASE_ROOT', undefined);
  vi.stubEnv('UPDATE_CENTER_RUNTIME_DIR', undefined);
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

function createTarget(sql?: string) {
  const connectionString = join(createTempDir('metapi-copy-target-'), 'target.sqlite');
  if (sql) {
    const db = new Database(connectionString);
    try { db.exec(sql); } finally { db.close(); }
  }
  const input = { dialect: 'sqlite' as const, connectionString, overwrite: false };
  const env = { DB_TYPE: input.dialect, DB_URL: connectionString, DATA_DIR: dataDir };
  return { input, env, floor: databaseFloorPath(env)! };
}

function useRelease(databaseCompatibility = current) {
  const release = createTempDir('metapi-copy-release-');
  const runtime = createTempDir('metapi-copy-runtime-');
  const contract = resolveGeneratedSchemaContractPath();
  vi.stubEnv('METAPI_RELEASE_ROOT', release);
  vi.stubEnv('UPDATE_CENTER_RUNTIME_DIR', runtime);
  mkdirSync(dirname(resolveGeneratedSchemaContractPath()), { recursive: true });
  copyFileSync(contract, resolveGeneratedSchemaContractPath());
  writeFileSync(join(release, 'release.json'), JSON.stringify({ version: '1.0.0', databaseCompatibility }));
  return runtime;
}

it.each([
  ['settings', `${settings}; INSERT INTO settings VALUES ('existing', '1')`],
  ['Settings', `CREATE TABLE "Settings" (key TEXT PRIMARY KEY, value TEXT); INSERT INTO "Settings" VALUES ('existing', '1')`],
  ['业务表', "CREATE TABLE analytics_projection_checkpoints (projector_key TEXT PRIMARY KEY); INSERT INTO analytics_projection_checkpoints VALUES ('existing')"],
])('%s 有数据且未勾选覆盖时，拒绝复制并保留目标文件和兼容记录', async (_, sql) => {
  const { input, env, floor } = createTarget(sql);
  const runtime = useRelease();
  recordDatabaseAttempt(runtime, { version: '0.9.0', databaseCompatibility: previous }, 'fixture', env);
  const files = [input.connectionString, floor, join(runtime, 'database-state.json')];
  const before = files.map((file) => readFileSync(file));
  await expect(migrateCurrentDatabase(input)).rejects.toThrow('目标数据库已包含数据。若确认覆盖，请勾选“覆盖目标数据库现有数据”');
  files.forEach((file, i) => expect(readFileSync(file).equals(before[i])).toBe(true));
});

it('结构准备后其他连接写入数据时回滚复制，保留新增行且不写入快照', async () => {
  const { input } = createTarget();
  const client = await bootstrap.createRuntimeSchemaClient(input);
  vi.spyOn(bootstrap, 'createRuntimeSchemaClient').mockResolvedValueOnce(client);
  const begin = client.begin;
  const rollback = vi.spyOn(client, 'rollback');
  const writer = new Database(input.connectionString);
  try {
    vi.spyOn(client, 'begin').mockImplementationOnce(async () => {
      await begin();
      writer.exec("INSERT INTO settings (key, value) VALUES ('concurrent', '1')");
    });
    await expect(migrateCurrentDatabase(input)).rejects.toThrow('目标数据库已包含数据');
    expect(rollback).toHaveBeenCalledOnce();
    expect(writer.prepare('SELECT key, value FROM settings').all()).toEqual([{ key: 'concurrent', value: '1' }]);
  } finally {
    writer.close();
  }
});

it.each(['空库', '部分旧表', '完整空表'])('非 Bundle 环境可以复制到%s，不写兼容记录', async (kind) => {
  const { input, floor } = createTarget(kind === '部分旧表' ? settings : undefined);
  if (kind === '完整空表') await bootstrap.bootstrapRuntimeDatabaseSchema(input);
  await migrateCurrentDatabase(input);
  const db = new Database(input.connectionString, { readonly: true });
  try {
    expect(db.prepare("SELECT value FROM settings WHERE key = 'fixture'").pluck().get()).toBe('42');
    expect(db.pragma('journal_mode', { simple: true })).toBe('wal');
  } finally { db.close(); }
  expect(existsSync(floor)).toBe(false);
});

it('目标表检查出错时透传错误，不执行建表或写兼容记录', async () => {
  const { input, floor } = createTarget(settings);
  useRelease();
  const client = await bootstrap.createRuntimeSchemaClient(input);
  const failure = new Error('SELECT denied');
  vi.spyOn(client, 'queryScalar').mockRejectedValueOnce(failure);
  vi.spyOn(bootstrap, 'createRuntimeSchemaClient').mockResolvedValueOnce(client);
  const execute = vi.spyOn(client, 'execute');
  await expect(migrateCurrentDatabase(input)).rejects.toBe(failure);
  expect(execute).not.toHaveBeenCalled();
  expect(existsSync(floor)).toBe(false);
});

it.each([false, true])('目标兼容要求更高时在 DDL 前拒绝复制（overwrite=%s）', async (overwrite) => {
  const { input, env, floor } = createTarget(settings);
  const runtime = useRelease(previous);
  recordDatabaseAttempt(runtime, { version: '2.0.0', databaseCompatibility: current }, 'fixture', env);
  const before = readFileSync(input.connectionString);
  const record = readFileSync(floor, 'utf8');
  await expect(migrateCurrentDatabase({ ...input, overwrite })).rejects.toThrow('DATABASE_INCOMPATIBLE');
  expect(readFileSync(input.connectionString).equals(before)).toBe(true);
  expect(readFileSync(floor, 'utf8')).toBe(record);
});

it('执行 DDL 前即记录目标兼容要求，建表失败也保留记录', async () => {
  const { input, env } = createTarget();
  const runtime = useRelease();
  vi.spyOn(bootstrap, 'ensureRuntimeDatabaseSchema').mockRejectedValueOnce(new Error('DDL failed'));
  await expect(migrateCurrentDatabase(input)).rejects.toThrow('DDL failed');
  expect(readDatabaseHighWater(runtime, env)).toEqual(current);
});

it('复制后目标记录当前版本要求，源库同步、异步和更新中心读取结果不变', async () => {
  const { input, env, floor } = createTarget();
  const runtime = useRelease();
  recordDatabaseAttempt(runtime, { version: '0.9.0', databaseCompatibility: previous }, 'fixture', sourceEnv);
  const readSource = async () => [
    readDatabaseHighWater(runtime, sourceEnv),
    await readDatabaseHighWaterAsync(runtime, sourceEnv),
    await loadUpdateCenterDatabaseHighWater(runtime),
  ];
  expect(await readSource()).toEqual([previous, previous, previous]);
  await migrateCurrentDatabase(input);
  expect(await readDatabaseHighWaterAsync(runtime, env)).toEqual(current);
  expect(JSON.parse(readFileSync(floor, 'utf8')).databaseCompatibility).toEqual(current);
  expect(readFileSync(join(runtime, 'database-state.json'), 'utf8')).toBe(readFileSync(floor, 'utf8'));
  expect(await readSource()).toEqual([previous, previous, previous]);
});
