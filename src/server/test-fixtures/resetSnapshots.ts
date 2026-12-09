import { openTestDb } from './tempDb.js';
import { clearSnapshotCache } from '../services/snapshotCacheService.js';

export async function resetSnapshots() {
  const { db, schema } = await openTestDb();
  clearSnapshotCache();
  await db.delete(schema.adminSnapshots).run();
}
