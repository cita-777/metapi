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

it('切换到默认 SQLite 文件时由数据库填入代理文件时间', async () => {
  const { db, switchRuntimeDatabase } = await openTestDb();
  await switchRuntimeDatabase('sqlite', '');
  const timestamps = await db.get(sql`
    INSERT INTO proxy_files (public_id, owner_type, owner_id, filename, mime_type, byte_size, sha256, content_base64)
    VALUES ('file-test', 'global_proxy_token', 'global', 'empty.txt', 'text/plain', 0, 'test', '')
    RETURNING created_at = datetime('now'), updated_at = datetime('now'), deleted_at
  `);
  expect(timestamps).toEqual([1, 1, null]);
});
