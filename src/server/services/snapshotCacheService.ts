import { createBackgroundErrorReporter } from '../shared/errors.js';

type SnapshotCacheStatus =
  | "disabled"
  | "miss"
  | "hit"
  | "stale"
  | "refresh";

export type SnapshotEnvelope<T> = {
  payload: T;
  generatedAt: string;
  cacheStatus: SnapshotCacheStatus;
};

export type PersistedSnapshotRecord<T> = {
  payload: T;
  generatedAt: string;
  expiresAt: string;
  staleUntil: string;
};

export type SnapshotPersistenceAdapter<T> = {
  read: () => Promise<PersistedSnapshotRecord<T> | null>;
  write: (record: PersistedSnapshotRecord<T>) => Promise<void>;
};

type CachedSnapshot<T> = {
  payload: T;
  generatedAt: string;
  expiresAt: number;
  staleUntil: number;
};

type SnapshotCacheEntry<T> = {
  snapshot?: CachedSnapshot<T>;
  hydration?: Promise<void>;
  refresh?: Promise<CachedSnapshot<T>>;
};

type ReadSnapshotOptions<T> = {
  namespace: string;
  key: string;
  ttlMs: number;
  staleMs?: number;
  forceRefresh?: boolean;
  loader: () => Promise<T>;
  persistence?: SnapshotPersistenceAdapter<T>;
};

const SNAPSHOT_CACHE_MAX_ENTRIES = 64;
const failureReporters = new Map<string, ReturnType<typeof createBackgroundErrorReporter>>();
const snapshotCache = new Map<string, SnapshotCacheEntry<unknown>>();
// 只对已完成的快照做 LRU 淘汰。正在读库或刷新的键必须让后来者复用。
const idleKeys = new Set<string>();
// 已发出的写入无法撤回。同一键只留一个待写位置，慢写入期间反复刷新也只保存最新值。
type SnapshotWrite = () => Promise<void>;
const pendingWrites = new Map<string, SnapshotWrite | undefined>();

function reportSnapshotFailure(namespace: string, error: unknown) {
  let report = failureReporters.get(namespace);
  if (!report) {
    report = createBackgroundErrorReporter(`SnapshotCache/${namespace}`);
    failureReporters.set(namespace, report);
  }
  report(error);
}

function removeEntry(key: string) {
  snapshotCache.delete(key);
  idleKeys.delete(key);
}

function retainSnapshot(key: string, entry: SnapshotCacheEntry<unknown>) {
  if (entry.hydration || entry.refresh || snapshotCache.get(key) !== entry) return;
  if (!entry.snapshot) return removeEntry(key);
  idleKeys.add(key);
  if (idleKeys.size > SNAPSHOT_CACHE_MAX_ENTRIES) {
    const oldest = idleKeys.values().next();
    if (!oldest.done) removeEntry(oldest.value);
  }
}

async function hydrate<T>(
  entry: SnapshotCacheEntry<T>,
  namespace: string,
  persistence: SnapshotPersistenceAdapter<T>,
) {
  try {
    const record = await persistence.read();
    // 强制刷新不等磁盘读取，旧记录不可覆盖已经开始的刷新。
    if (!record || entry.snapshot || entry.refresh) return;
    entry.snapshot = {
      payload: record.payload,
      generatedAt: record.generatedAt,
      expiresAt: Date.parse(record.expiresAt),
      staleUntil: Date.parse(record.staleUntil),
    };
  } catch (error) {
    reportSnapshotFailure(namespace, error);
  }
}

async function persist(key: string, namespace: string, write: SnapshotWrite) {
  if (pendingWrites.has(key)) {
    pendingWrites.set(key, write);
    return;
  }
  let next: SnapshotWrite | undefined = write;
  while (next) {
    pendingWrites.set(key, undefined);
    try {
      await next();
    } catch (error) {
      reportSnapshotFailure(namespace, error);
    }
    next = pendingWrites.get(key);
  }
  pendingWrites.delete(key);
}

async function loadSnapshot<T>(
  entry: SnapshotCacheEntry<T>,
  { loader, ttlMs, staleMs }: ReadSnapshotOptions<T>,
): Promise<CachedSnapshot<T>> {
  const payload = await loader();
  const now = Date.now();
  const expiresAt = now + Math.max(1, ttlMs);
  const snapshot = {
    payload,
    generatedAt: new Date(now).toISOString(),
    expiresAt,
    staleUntil: Math.max(expiresAt, now + (staleMs ?? ttlMs * 6)),
  };

  entry.snapshot = snapshot;
  return snapshot;
}

async function refresh<T>(key: string, entry: SnapshotCacheEntry<T>, options: ReadSnapshotOptions<T>) {
  // 强制刷新只复用尚未完成的查询。旧快照等待写入时就可以开始下一次查询。
  const snapshot = await loadSnapshot(entry, options).finally(() => {
    delete entry.refresh;
    retainSnapshot(key, entry);
  });
  const { persistence, namespace } = options;
  // 旧加载不能挤掉等待保存的新值。轮到写入时再检查一次，期间可能已清空或淘汰。
  if (persistence && snapshotCache.get(key)?.snapshot === snapshot) {
    void persist(key, namespace, async () => {
      if (snapshotCache.get(key)?.snapshot !== snapshot) return;
      await persistence.write({
        payload: snapshot.payload,
        generatedAt: snapshot.generatedAt,
        expiresAt: new Date(snapshot.expiresAt).toISOString(),
        staleUntil: new Date(snapshot.staleUntil).toISOString(),
      });
    });
  }
  return snapshot;
}

function envelope<T>({ payload, generatedAt }: CachedSnapshot<T>, cacheStatus: SnapshotCacheStatus): SnapshotEnvelope<T> {
  return { payload, generatedAt, cacheStatus };
}

export async function readSnapshotCache<T>(options: ReadSnapshotOptions<T>): Promise<SnapshotEnvelope<T>> {
  const { namespace, forceRefresh, persistence } = options;
  const key = `${namespace}:${options.key}`;
  const existing = snapshotCache.get(key) as SnapshotCacheEntry<T> | undefined;
  const entry = existing ?? {};
  if (existing) idleKeys.delete(key);
  else snapshotCache.set(key, entry);
  if (!forceRefresh && !entry.snapshot && !entry.refresh && persistence) {
    entry.hydration ??= hydrate(entry, namespace, persistence).finally(() => {
      delete entry.hydration;
    });
    await entry.hydration;
  }

  const cached = entry.snapshot;
  const now = Date.now();
  if (!forceRefresh && cached && cached.expiresAt > now) {
    retainSnapshot(key, entry);
    return envelope(cached, "hit");
  }
  const stale = !forceRefresh && cached && cached.staleUntil > now;
  if (!entry.refresh) {
    entry.refresh = refresh(key, entry, options);
    if (stale) void entry.refresh.catch((error) => reportSnapshotFailure(namespace, error));
  }
  if (stale) return envelope(cached, "stale");
  return envelope(await entry.refresh, forceRefresh || cached ? "refresh" : "miss");
}

export function clearSnapshotCache(namespace?: string) {
  if (!namespace) {
    snapshotCache.clear();
    idleKeys.clear();
    return;
  }
  for (const key of snapshotCache.keys()) {
    if (key.startsWith(`${namespace}:`)) removeEntry(key);
  }
}
