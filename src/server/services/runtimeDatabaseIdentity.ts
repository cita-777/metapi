import { statSync } from 'node:fs';
import { databaseFloorPath, resolveRuntimeSqlitePath } from '../../../scripts/runtime/database-state.mjs';
import { config } from '../config.js';

// 选库、迁移和清理都要识别指向当前库的别名。外部库沿用升级保护的身份规则。
export function isCurrentDatabase(dialect: typeof config.dbType, url: string) {
  if (dialect !== config.dbType) return false;
  if (url === config.dbUrl) return true;
  if (dialect !== 'sqlite') {
    const identity = (DB_URL: string) => databaseFloorPath({ ...process.env, DB_TYPE: dialect, DB_URL, DATA_DIR: config.dataDir });
    return identity(url) === identity(config.dbUrl);
  }
  const active = resolveRuntimeSqlitePath(config.dbUrl, config.dataDir);
  const target = resolveRuntimeSqlitePath(url, config.dataDir);
  if (active === target) return true;
  if (active === ':memory:' || target === ':memory:') return false;
  const a = statSync(active, { throwIfNoEntry: false });
  const b = statSync(target, { throwIfNoEntry: false });
  return !!a && !!b && a.dev === b.dev && a.ino === b.ino;
}
