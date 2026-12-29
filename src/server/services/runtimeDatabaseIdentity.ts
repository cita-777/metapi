import { statSync } from 'node:fs';
import { externalDatabaseIdentity, resolveRuntimeSqlitePath } from '../../../scripts/runtime/database-state.mjs';
import { config } from '../config.js';
import { isNonEmptyString } from '../shared/values.js';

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

type MysqlRead = (statement: string) => Promise<Record<string, unknown>[]>;

// socketPath 会让 mysql2 忽略 URL 的主机和端口，TCP 也可能有别名。只比较两条实际连接，
// 不把实例信息持久化到升级高水位。库名按服务端的大小写规则比较，避免连接字符集影响结果。
export async function compareMysqlDatabases(source: MysqlRead, target: MysqlRead) {
  const name = 'SELECT HEX(IF(@@lower_case_table_names = 0, DATABASE(), LOWER(DATABASE()))) AS db_name';
  const [active] = await source(name);
  const [destination] = await target(name);
  if (!isNonEmptyString(active?.db_name) || !isNonEmptyString(destination?.db_name)) return 'unknown';
  if (active.db_name !== destination.db_name) return 'different';

  // SHOW 只返回引擎支持的变量。MySQL 和 MariaDB 分别支持 server_uuid 和 server_uid。
  const variables = "SHOW GLOBAL VARIABLES WHERE Variable_name IN ('server_uuid', 'server_uid')";
  const from = await source(variables);
  const to = await target(variables);
  for (const key of ['server_uuid', 'server_uid']) {
    const left = from.find((row) => row.Variable_name === key)?.Value;
    const right = to.find((row) => row.Variable_name === key)?.Value;
    if (isNonEmptyString(left) && isNonEmptyString(right)) return left === right ? 'same' : 'different';
  }
  return 'unknown';
}
