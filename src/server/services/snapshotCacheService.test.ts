import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  clearSnapshotCache,
  readSnapshotCache,
  type PersistedSnapshotRecord,
} from "./snapshotCacheService.js";

describe("snapshotCacheService", () => {
  beforeEach(() => clearSnapshotCache());

  it.each([["仪表盘", "dashboard-summary"], ["全部", undefined]])("清空%s缓存后晚到的旧结果不能覆盖新快照", async (_, scope) => {
    const pending = Promise.withResolvers<number>();
    const write = vi.fn(async (_record: PersistedSnapshotRecord<number>) => {});
    const options = {
      namespace: "dashboard-summary", key: "totals", ttlMs: 60_000,
      persistence: { read: async () => null, write },
      loader: vi.fn<() => Promise<number>>().mockReturnValueOnce(pending.promise).mockResolvedValue(2),
    };
    const old = readSnapshotCache({ ...options, forceRefresh: true });
    clearSnapshotCache(scope);
    const fresh = await readSnapshotCache({ ...options, forceRefresh: true });
    pending.resolve(1);
    expect((await old).payload).toBe(1);
    expect(fresh.payload).toBe(2);
    expect(await readSnapshotCache(options)).toMatchObject({ cacheStatus: "hit", payload: 2 });
    expect(write.mock.calls.map(([record]) => record.payload)).toEqual([2]);
  });

  it.each(["读取持久层", "加载新值"])("缓存满时共享仍在%s的请求，完成后照常淘汰", async (stage) => {
    const hold = Promise.withResolvers<void>();
    const started = Promise.withResolvers<void>();
    const wait = () => {
      started.resolve();
      return hold.promise;
    };
    const read = vi.fn(async () => {
      if (stage === "读取持久层") await wait();
      return null;
    });
    const loader = vi.fn(async () => {
      if (stage === "加载新值") await wait();
      return 42;
    });
    const options = {
      namespace: "stats", key: "slow", ttlMs: 60_000, loader,
      persistence: { read, write: async () => {} },
    };
    const other = (key: number) => readSnapshotCache({
      namespace: "stats", key: String(key), ttlMs: 60_000, loader: async () => key,
    });

    const first = readSnapshotCache(options);
    await started.promise;
    for (let i = 0; i < 64; i++) await other(i);
    const second = readSnapshotCache(options);
    hold.resolve();
    expect((await Promise.all([first, second])).map((result) => result.payload)).toEqual([42, 42]);
    expect(read).toHaveBeenCalledOnce();
    expect(loader).toHaveBeenCalledOnce();
    expect((await other(1)).cacheStatus).toBe("hit");
    expect((await other(0)).cacheStatus).toBe("miss");
  });

  it("旧请求失败不应让并发读取重复触发新加载", async () => {
    const first = Promise.withResolvers<number>();
    const next = Promise.withResolvers<number>();
    const loader = vi.fn<() => Promise<number>>().mockReturnValueOnce(first.promise).mockReturnValue(next.promise);
    const options = { namespace: "site-stats", key: "stats", ttlMs: 60_000, loader };
    const failed = expect(readSnapshotCache(options)).rejects.toThrow("old");
    clearSnapshotCache(options.namespace);
    const fresh = readSnapshotCache(options);
    first.reject(new Error("old"));
    await failed;
    const joined = readSnapshotCache(options);
    next.resolve(2);
    expect((await Promise.all([fresh, joined])).map((entry) => entry.payload)).toEqual([2, 2]);
    expect(loader).toHaveBeenCalledTimes(2);
  });

  it("并发读取共享持久化查询，并在读取完成时判断是否过期", async () => {
    vi.useFakeTimers();
    try {
      vi.setSystemTime(0);
      const disk = Promise.withResolvers<PersistedSnapshotRecord<number>>();
      const read = vi.fn(() => disk.promise);
      const options = {
        namespace: "dashboard-insights", key: "period", ttlMs: 10,
        loader: vi.fn(async () => 2), persistence: { read, write: vi.fn(async () => {}) },
      };
      const results = [readSnapshotCache(options), readSnapshotCache(options)];
      vi.setSystemTime(30);
      disk.resolve({
        payload: 1, generatedAt: new Date(0).toISOString(),
        expiresAt: new Date(10).toISOString(), staleUntil: new Date(20).toISOString(),
      });
      expect((await Promise.all(results)).map((entry) => entry.payload)).toEqual([2, 2]);
      expect(read).toHaveBeenCalledOnce();
      expect(options.loader).toHaveBeenCalledOnce();
    } finally {
      vi.useRealTimers();
    }
  });

  it("强制刷新不等待旧的持久化读取，迟到的记录不会替换新值", async () => {
    const disk = Promise.withResolvers<PersistedSnapshotRecord<number>>();
    const options = {
      namespace: "accounts-snapshot", key: "accounts", ttlMs: 60_000,
      loader: vi.fn(async () => 2),
      persistence: { read: () => disk.promise, write: vi.fn(async () => {}) },
    };
    const reading = readSnapshotCache(options);
    const refreshed = await readSnapshotCache({ ...options, forceRefresh: true });
    expect(refreshed).toMatchObject({ cacheStatus: "refresh", payload: 2 });
    const future = new Date(Date.now() + 60_000).toISOString();
    disk.resolve({ payload: 1, generatedAt: new Date().toISOString(), expiresAt: future, staleUntil: future });
    expect(await reading).toMatchObject({ cacheStatus: "hit", payload: 2 });
    expect(options.loader).toHaveBeenCalledOnce();
  });

  it.each([false, true])("旧写入未完成时强制刷新仍加载新值，并按顺序落库（清空缓存 %s）", async (clear) => {
    const writing = Promise.withResolvers<void>();
    const finish = Promise.withResolvers<void>();
    const saved = Promise.withResolvers<void>();
    const persisted: number[] = [];
    const loader = vi.fn<() => Promise<number>>().mockResolvedValueOnce(1).mockResolvedValue(2);
    const options = {
      namespace: "accounts-snapshot", key: "accounts", ttlMs: 60_000, loader,
      persistence: {
        read: async () => null,
        write: async ({ payload }: PersistedSnapshotRecord<number>) => {
          if (payload === 1) {
            writing.resolve();
            await finish.promise;
          }
          persisted.push(payload);
          if (payload === 2) saved.resolve();
        },
      },
    };
    const first = readSnapshotCache(options);
    await writing.promise;
    if (clear) clearSnapshotCache(options.namespace);
    const force = () => readSnapshotCache({ ...options, forceRefresh: true });
    try {
      const results = await Promise.all([first, force(), force()]);
      expect(results.map((item) => item.payload)).toEqual([1, 2, 2]);
      expect(await readSnapshotCache(options)).toMatchObject({ cacheStatus: "hit", payload: 2 });
      expect(loader).toHaveBeenCalledTimes(2);
      expect(persisted).toEqual([]);
    } finally {
      finish.resolve();
    }
    await saved.promise;
    expect(persisted).toEqual([1, 2]);
  });

  it("旧查询晚到时不会挤掉排队中的最新快照", async () => {
    const finish = Promise.withResolvers<void>();
    const obsolete = Promise.withResolvers<number>();
    const saved = Promise.withResolvers<void>();
    const writes: number[] = [];
    const options = {
      namespace: "site-stats", key: "pending", ttlMs: 60_000, forceRefresh: true,
      persistence: {
        read: async () => null,
        write: async ({ payload }: PersistedSnapshotRecord<number>) => {
          writes.push(payload);
          if (payload === 1) await finish.promise;
          else saved.resolve();
        },
      },
    };
    const load = (value: number | Promise<number>) => readSnapshotCache({ ...options, loader: async () => value });
    await load(1);
    const old = load(obsolete.promise);
    clearSnapshotCache(options.namespace);
    await load(3);
    await load(4);
    obsolete.resolve(2);
    expect((await old).payload).toBe(2);
    expect(writes).toEqual([1]);
    finish.resolve();
    await saved.promise;
    expect(writes).toEqual([1, 4]);
  });

  it("后台刷新按 namespace 独立限频，日志不包含 key、参数或原始错误", async () => {
    vi.useFakeTimers();
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const snapshots = [
      { namespace: "dashboard-summary", key: "private-one" },
      { namespace: "dashboard-summary", key: "private-two" },
      { namespace: "site-stats", key: "private-three" },
    ];
    const loader = vi.fn(async () => 42);
    const read = (snapshot: typeof snapshots[number]) =>
      readSnapshotCache({ ...snapshot, ttlMs: 1, staleMs: 120_000, loader });
    try {
      await Promise.all(snapshots.map(read));
      await vi.advanceTimersByTimeAsync(2);
      loader.mockRejectedValue(Object.assign(new Error("SELECT private_value, params: secret"), { code: "22003" }));
      const stale = await Promise.all(snapshots.map(read));
      expect(stale.every((entry) => entry.cacheStatus === "stale" && entry.payload === 42)).toBe(true);
      await vi.advanceTimersByTimeAsync(0);
      expect(warn).toHaveBeenCalledTimes(2);
      expect(warn).toHaveBeenCalledWith(expect.stringContaining("dashboard-summary"));
      expect(warn).toHaveBeenCalledWith(expect.stringContaining("site-stats"));
      expect(warn.mock.calls.flat().join(" ")).not.toMatch(/private|SELECT|params|secret/);
      await vi.advanceTimersByTimeAsync(60_000);
      await read(snapshots[0]);
      await vi.advanceTimersByTimeAsync(0);
      expect(warn).toHaveBeenCalledTimes(3);
    } finally {
      warn.mockRestore();
      vi.useRealTimers();
    }
  });

  it.each(["read", "write"])("degrades persistence %s failure without breaking the read path", async (operation) => {
    const namespace = `persistence-${operation}`;
    const fail = async () => { throw new Error(`${operation} failed`); };
    const consoleWarn = vi.spyOn(console, "warn").mockImplementation(() => {});
    try {
      const result = await readSnapshotCache({
        namespace,
        key: "persistence-failure",
        ttlMs: 1000,
        loader: async () => ({ ok: true }),
        persistence: {
          read: operation === "read" ? fail : async () => null,
          write: operation === "write" ? fail : async () => {},
        },
      });

      expect(result.payload).toEqual({ ok: true });
      expect(result.cacheStatus).toBe("miss");
      await vi.waitFor(() => expect(consoleWarn).toHaveBeenCalledTimes(1));
      expect(consoleWarn).toHaveBeenCalledWith(expect.stringContaining(namespace));
      expect(consoleWarn.mock.calls.flat().join(" ")).not.toMatch(/persistence-failure|read failed|write failed/);
    } finally {
      consoleWarn.mockRestore();
    }
  });

  it("reuses an in-flight loader after async hydration misses", async () => {
    let loaderCalls = 0;
    const persistenceRead = vi.fn(async (): Promise<PersistedSnapshotRecord<number> | null> => {
      await new Promise((resolve) => setTimeout(resolve, 10));
      return null;
    });

    const [left, right] = await Promise.all([
      readSnapshotCache({
        namespace: "test",
        key: "coalesce",
        ttlMs: 1000,
        loader: async () => {
          loaderCalls += 1;
          await new Promise((resolve) => setTimeout(resolve, 20));
          return 42;
        },
        persistence: {
          read: persistenceRead,
          write: async () => {},
        },
      }),
      readSnapshotCache({
        namespace: "test",
        key: "coalesce",
        ttlMs: 1000,
        loader: async () => {
          loaderCalls += 1;
          await new Promise((resolve) => setTimeout(resolve, 20));
          return 42;
        },
        persistence: {
          read: persistenceRead,
          write: async () => {},
        },
      }),
    ]);

    expect(left.payload).toBe(42);
    expect(right.payload).toBe(42);
    expect(loaderCalls).toBe(1);
  });
});
