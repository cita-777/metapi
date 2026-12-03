import { readDatabaseHighWater } from '../../../scripts/runtime/database-state.mjs';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { canRunDatabaseContract, normalizeDatabaseCompatibility, type DatabaseCompatibility } from '../../../scripts/runtime/update-contract.mjs';
import { readUpdateCenterPointer } from './updateCenterRuntimeStateService.js';

export const DATABASE_COMPATIBILITY_BLOCKED_REASON = '目标版本不支持数据库已经执行或尝试的 schema / migration；请等待包含这些迁移的正式版，或由管理员手动恢复匹配的数据库备份。';

export async function loadUpdateCenterDatabaseHighWater(runtimeDir: string): Promise<DatabaseCompatibility | null> {
  const persisted = readDatabaseHighWater(runtimeDir);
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
