import { eq } from 'drizzle-orm';
import { db, schema } from '../db/index.js';

const REFRESH_INTERVAL_MS = 3_000;
type Snapshot = { enabled: boolean | undefined; refreshAt: number };
let snapshot: Snapshot | undefined;

export function invalidateOriginalContentSites() {
  snapshot = undefined;
}

// 未知时先暂存，实际是否原样发送仍由选中的站点决定。
export function mayHaveOriginalContentSite(): boolean {
  const now = Date.now();
  if (!snapshot || now >= snapshot.refreshAt) {
    // 每次刷新只写自己的对象。查询卡住被接替或站点变更后，迟到的结果自然失效。
    snapshot = { enabled: snapshot?.enabled, refreshAt: now + REFRESH_INTERVAL_MS };
    void refresh(snapshot);
  }
  return snapshot.enabled ?? true;
}

async function refresh(current: Snapshot) {
  try {
    const site = await db.select({ id: schema.sites.id }).from(schema.sites)
      .where(eq(schema.sites.preserveOriginalContent, true)).limit(1).get();
    current.enabled = !!site;
  } catch {
    // 读取失败时沿用上次结果，等下一轮再查。
  }
  current.refreshAt = Date.now() + REFRESH_INTERVAL_MS;
}
