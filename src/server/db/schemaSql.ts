import { getTableColumns, getTableName, type Table } from 'drizzle-orm';

export function normalizeSchemaErrorMessage(error: unknown): string {
  if (typeof error === 'object' && error && 'message' in error) {
    return String(error.message || '');
  }
  return String(error || '');
}

export function isDuplicateColumnError(error: unknown): boolean {
  const lowered = normalizeSchemaErrorMessage(error).toLowerCase();
  return lowered.includes('duplicate column')
    || lowered.includes('already exists')
    || lowered.includes('duplicate column name');
}

export function splitMigrationStatements(sqlText: string): string[] {
  return sqlText
    .split('--> statement-breakpoint')
    .map((statement) => statement.trim())
    .filter((statement) => statement.length > 0);
}

export function splitSqlStatements(sqlText: string): string[] {
  const withoutCommentLines = sqlText
    .split(/\r?\n/g)
    .filter((line) => !line.trim().startsWith('--'))
    .join('\n');

  return withoutCommentLines
    .split(/;\s*(?:\r?\n|$)/g)
    .map((statement) => statement.trim())
    .filter((statement) => statement.length > 0);
}

export async function executeAddColumn(inspector: { execute(sqlText: string): Promise<void> }, sqlText: string): Promise<void> {
  try {
    await inspector.execute(sqlText);
  } catch (error) {
    if (!isDuplicateColumnError(error)) {
      throw error;
    }
  }
}

/** 在恢复事务提交前推进显式 ID 使用的 PostgreSQL 序列，保留已经分配过的更高 ID。 */
export async function advanceRestoredPostgresSequences(
  tables: readonly Table[],
  execute: (statement: string) => Promise<unknown>,
) {
  const names = tables.filter((table) => 'id' in getTableColumns(table)).map(getTableName);
  if (!names.length) return;
  await execute(`LOCK TABLE ${names.map((name) => `"${name}"`).join(', ')} IN SHARE ROW EXCLUSIVE MODE`);
  for (const name of names) {
    const sequence = `pg_get_serial_sequence('${name}', 'id')::regclass`;
    await execute(`SELECT setval(${sequence}, MAX(id), true) FROM "${name}"
      HAVING MAX(id) > COALESCE(pg_sequence_last_value(${sequence}), 0)`);
  }
}
