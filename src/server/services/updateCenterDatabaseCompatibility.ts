import { readDatabaseHighWaterAsync, recordDatabaseAttemptAsync } from '../../../scripts/runtime/database-state.mjs';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { canRunDatabaseContract, normalizeDatabaseCompatibility, type DatabaseCompatibility } from '../../../scripts/runtime/update-contract.mjs';
import { config } from '../config.js';
import { readUpdateCenterPointer } from './updateCenterRuntimeStateService.js';

export const DATABASE_COMPATIBILITY_BLOCKED_REASON = '目标版本不支持数据库已经执行或尝试的 schema / migration；请等待包含这些迁移的正式版，或由管理员手动恢复匹配的数据库备份。';

export async function loadUpdateCenterDatabaseHighWater(runtimeDir: string): Promise<DatabaseCompatibility | null> {
  if (config.dbType === 'sqlite' && config.dbUrl.trim() === ':memory:') return null;
  const persisted = await readDatabaseHighWaterAsync(runtimeDir, { ...process.env, DB_TYPE: config.dbType, DB_URL: config.dbUrl, DATA_DIR: config.dataDir });
  if (persisted) return persisted;
  const current = readUpdateCenterPointer(runtimeDir, 'current');
  if (!current) return null;
  const payload = JSON.parse(await readFile(join(current, 'release.json'), 'utf8')) as { databaseCompatibility?: unknown };
  const contract = normalizeDatabaseCompatibility(payload.databaseCompatibility);
  if (payload.databaseCompatibility != null && !contract) throw new Error('current database compatibility manifest is invalid');
  return contract;
}

export async function updateCenterDatabaseBlockReason(runtimeDir: string, target: unknown, allowForward = false): Promise<string | null> {
  try {
    return canRunDatabaseContract(target, await loadUpdateCenterDatabaseHighWater(runtimeDir), allowForward)
      ? null : DATABASE_COMPATIBILITY_BLOCKED_REASON;
  } catch {
    return '数据库兼容性记录损坏或不可读取，无法安全切换版本。';
  }
}

/** 必须在环境或保存设置选择的数据库执行任何DDL之前调用。 */
export async function prepareUpdateCenterDatabaseAttempt(input: {
  dialect: 'sqlite' | 'mysql' | 'postgres'; connectionString?: string; dataDir?: string;
}): Promise<void> {
  const releaseRoot = process.env.METAPI_RELEASE_ROOT;
  const runtime = process.env.UPDATE_CENTER_RUNTIME_DIR;
  if (!releaseRoot || !runtime) return;
  const payload = JSON.parse(await readFile(join(releaseRoot, 'release.json'), 'utf8'));
  const contract = normalizeDatabaseCompatibility(payload.databaseCompatibility);
  if (!contract) throw new Error('DATABASE_INCOMPATIBLE: running release has no valid database contract');
  const env = { ...process.env, DB_TYPE: input.dialect, DB_URL: input.connectionString || '', DATA_DIR: input.dataDir || config.dataDir };
  const high = await readDatabaseHighWaterAsync(runtime, env);
  if (!canRunDatabaseContract(contract, high, true)) throw new Error('DATABASE_INCOMPATIBLE: selected database cannot run this release');
  await recordDatabaseAttemptAsync(runtime, { version: payload.version, databaseCompatibility: contract }, 'server-bootstrap', env);
}
