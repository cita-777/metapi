import type Database from 'better-sqlite3';
import { sql, type SQLWrapper } from 'drizzle-orm';
import { proxyProtocolPrefix } from '../../shared/proxyLogMeta.js';
import type { RuntimeDbDialect } from './index.js';

export function registerProxyLogSearch(sqlite: Database.Database) {
  sqlite.function('proxy_log_search_text', { deterministic: true }, (value: unknown) =>
    typeof value === 'string' ? value.replace(proxyProtocolPrefix, '') : null);
}

/** 过滤在分页和聚合前完成。MySQL 即使使用大小写不敏感的排序规则也要严格校验前缀。 */
export function proxyLogSearchText(column: SQLWrapper, dialect: RuntimeDbDialect) {
  if (dialect === 'sqlite') return sql<string>`proxy_log_search_text(${column})`;
  if (dialect === 'mysql') return sql<string>`regexp_replace(${column}, ${proxyProtocolPrefix.source}, '', 1, 1, 'c')`;
  return sql<string>`regexp_replace(${column}, ${proxyProtocolPrefix.source}, '')`;
}
