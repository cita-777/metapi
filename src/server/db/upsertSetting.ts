import { mysqlDuplicateUpdate } from './dialectQueries.js';
import { db, runtimeDbDialect, schema } from './index.js';

export async function upsertSetting(key: string, value: unknown, txDb: Pick<typeof db, 'insert'> = db): Promise<void> {
  const set = { value: JSON.stringify(value) };
  const insert = txDb.insert(schema.settings).values({ key, ...set });
  if (runtimeDbDialect === 'mysql') {
    await mysqlDuplicateUpdate(insert, set);
  } else {
    await insert.onConflictDoUpdate({ target: schema.settings.key, set }).run();
  }
}

export function parseSettingValue(raw: string | null): unknown {
  if (raw === null || raw === undefined) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return raw;
  }
}
