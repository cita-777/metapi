import { useEffect, useState } from "react";

export const SNAPSHOT_FRESHNESS_MS = 60_000;
export function isSnapshotFresh(
  generatedAt: string | null | undefined,
  now = Date.now(),
): boolean {
  const timestamp = generatedAt ? Date.parse(generatedAt) : NaN;
  return (
    Number.isFinite(timestamp) &&
    timestamp <= now + 5_000 &&
    now - timestamp < SNAPSHOT_FRESHNESS_MS
  );
}

/** 仅使展示过期，不增加网络请求；新快照由页面原有刷新链路提供。 */
export function useSnapshotFreshness(
  generatedAt: string | null | undefined,
): boolean {
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    const current = Date.now();
    setNow(current);
    if (!isSnapshotFresh(generatedAt, current)) return;
    const timer = setTimeout(
      () => setNow(Date.now()),
      Math.max(1, Date.parse(generatedAt!) + SNAPSHOT_FRESHNESS_MS - current),
    );
    return () => clearTimeout(timer);
  }, [generatedAt]);
  return isSnapshotFresh(generatedAt, Math.max(now, Date.now()));
}
