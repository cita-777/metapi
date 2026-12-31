import { dataDir, openTestDb } from '../test-fixtures/tempDb.js';
import { realpathSync } from 'node:fs';
import { sql } from 'drizzle-orm';
import { join } from 'node:path';
import { expect, it } from 'vitest';

it('opens SQLite under the configured DATA_DIR when DB_URL is empty', async () => {
  const { db } = await openTestDb();
  const [file] = await db.get<[string]>(sql`SELECT file FROM pragma_database_list WHERE name = 'main'`);
  expect(realpathSync(file)).toBe(realpathSync(join(dataDir, 'hub.db')));
});
