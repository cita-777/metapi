import { eq, isNull, sql, type SQLWrapper } from 'drizzle-orm';
import type { RuntimeDbDialect } from './index.js';

/** 凭据与配置快照按字节匹配，避免 MySQL 默认排序规则忽略大小写或尾部空格。 */
export function exactTextMatch(column: SQLWrapper, value: string | SQLWrapper | null, dialect: RuntimeDbDialect) {
  if (value === null) return isNull(column);
  return dialect === 'mysql' ? sql`cast(${column} as binary) = cast(${value} as binary)` : eq(column, value);
}
