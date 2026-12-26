/** 数据库可容纳有符号 64 位整数，但用量计算、备份与 API 都使用 JS number。 */
export function usageInteger(value: unknown): number {
  if (typeof value === 'number' || typeof value === 'bigint' || (typeof value === 'string' && /^-?\d+$/.test(value))) {
    const numeric = Number(value);
    if (Number.isSafeInteger(numeric)) return numeric;
  }
  throw new RangeError('数据库整数超出 JS 安全整数范围');
}

// safeIntegers() 让 SQLite 在转换前区分 INTEGER 和 REAL，聚合与原生 SQL 也能检查精度。
export function decodeSqliteIntegers(row: unknown[] | Record<string, unknown>) {
  if (Array.isArray(row)) {
    for (let i = 0; i < row.length; i++) {
      if (typeof row[i] === 'bigint') row[i] = usageInteger(row[i]);
    }
  } else {
    for (const [key, value] of Object.entries(row)) {
      if (typeof value === 'bigint') row[key] = usageInteger(value);
    }
  }
}
