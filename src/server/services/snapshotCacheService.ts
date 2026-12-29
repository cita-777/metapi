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
// 缓存清空时已交给数据库的写入仍在执行。同一键的新写入要等它结束。
const pendingWrites = new Map<string, Promise<void>>();

function reportSnapshotFailure(namespace: string, error: unknown) {
  let report = failureReporters.get(namespace);
  if (!report) {
    report = createBackgroundErrorReporter(`SnapshotCache/${namespace}`);
    failureReporters.set(namespace, report);
  }
  report(error);
}

function entryFor<T>(key: string): SnapshotCacheEntry<T> {
  const entry = snapshotCache.get(key) as SnapshotCacheEntry<T> | undefined;
  const current = entry ?? {};
  if (entry) snapshotCache.delete(key);
  snapshotCache.set(key, current);
  if (snapshotCache.size > SNAPSHOT_CACHE_MAX_ENTRIES) {
    const oldest = snapshotCache.keys().next();
    if (!oldest.done) snapshotCache.delete(oldest.value);
  }
  return current;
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
  });
  const { persistence, namespace } = options;
  if (!persistence) return snapshot;

  const previous = pendingWrites.get(key) ?? Promise.resolve();
  const write = previous.then(() => {
    // 排队期间可能已清空、淘汰或刷新，旧结果只交给原调用方。
    if (snapshotCache.get(key)?.snapshot !== snapshot) return;
    return persistence.write({
      payload: snapshot.payload,
      generatedAt: snapshot.generatedAt,
      expiresAt: new Date(snapshot.expiresAt).toISOString(),
      staleUntil: new Date(snapshot.staleUntil).toISOString(),
    });
  }).catch((error) => reportSnapshotFailure(namespace, error));
  pendingWrites.set(key, write);
  await write;
  if (pendingWrites.get(key) === write) pendingWrites.delete(key);
  return snapshot;
}

function envelope<T>({ payload, generatedAt }: CachedSnapshot<T>, cacheStatus: SnapshotCacheStatus): SnapshotEnvelope<T> {
  return { payload, generatedAt, cacheStatus };
}

export async function readSnapshotCache<T>(options: ReadSnapshotOptions<T>): Promise<SnapshotEnvelope<T>> {
  const { namespace, forceRefresh, persistence } = options;
  const key = `${namespace}:${options.key}`;
  const entry = entryFor<T>(key);
  if (!forceRefresh && !entry.snapshot && !entry.refresh && persistence) {
    entry.hydration ??= hydrate(entry, namespace, persistence).finally(() => {
      delete entry.hydration;
    });
    await entry.hydration;
  }

  const cached = entry.snapshot;
  const now = Date.now();
  if (!forceRefresh && cached && cached.expiresAt > now) return envelope(cached, "hit");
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
    return;
  }
  for (const key of snapshotCache.keys()) {
    if (key.startsWith(`${namespace}:`)) snapshotCache.delete(key);
  }
}
