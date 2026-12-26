import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  clearSnapshotCache,
  readSnapshotCache,
  type PersistedSnapshotRecord,
} from "./snapshotCacheService.js";

describe("snapshotCacheService", () => {
  beforeEach(() => clearSnapshotCache());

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
      expect(consoleWarn).toHaveBeenCalledTimes(1);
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
