import { statSync } from 'node:fs';
import { externalDatabaseIdentity, resolveRuntimeSqlitePath } from '../../../scripts/runtime/database-state.mjs';
import { config } from '../config.js';

// 迁移和清理都要识别指向当前库的别名。
export function isCurrentDatabase(dialect: typeof config.dbType, url: string, ssl = false) {
  if (dialect !== config.dbType) return false;
  if (url === config.dbUrl && ssl === config.dbSsl) return true;
  if (dialect !== 'sqlite') {
    return externalDatabaseIdentity(dialect, url, ssl) === externalDatabaseIdentity(dialect, config.dbUrl, config.dbSsl);
  }
  const active = resolveRuntimeSqlitePath(config.dbUrl, config.dataDir);
  const target = resolveRuntimeSqlitePath(url, config.dataDir);
  if (active === target) return true;
  if (active === ':memory:' || target === ':memory:') return false;
  const a = statSync(active, { throwIfNoEntry: false });
  const b = statSync(target, { throwIfNoEntry: false });
  return !!a && !!b && a.dev === b.dev && a.ino === b.ino;
}
