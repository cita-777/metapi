export type SiteSpeedResult =
  | { status: 'done'; ms: number }
  | { status: 'timeout' }
  | { status: 'failed' };

type ProbeOptions = {
  signal: AbortSignal;
  onResult: (index: number, result: SiteSpeedResult) => void;
  concurrency?: number;
  timeoutMs?: number;
};

async function probeSite(
  url: string,
  parent: AbortSignal,
  timeoutMs: number,
): Promise<SiteSpeedResult> {
  const probe = new AbortController();
  const signal = probe.signal;
  if (parent.aborted) {
    probe.abort(parent.reason);
    return { status: 'failed' };
  }
  const onParentAbort = () => probe.abort(parent.reason);
  parent.addEventListener('abort', onParentAbort, { once: true });
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    probe.abort();
  }, timeoutMs);
  // 即使底层请求没有及时响应取消，也要让队列继续并释放定时器。
  const aborted = new Promise<never>((_, reject) => {
    signal.onabort = () => reject(signal.reason);
  });
  try {
    const start = performance.now();
    const response = await Promise.race([
      fetch(`${url}/v1/models`, { method: 'GET', mode: 'no-cors', signal }),
      aborted,
    ]);
    // 跨域的 opaque 响应无法读取 HTTP 状态，收到响应即完成测速。
    if (response.type !== 'opaque' && !response.ok) return { status: 'failed' };
    return { status: 'done', ms: Math.round(performance.now() - start) };
  } catch {
    return { status: timedOut ? 'timeout' : 'failed' };
  } finally {
    clearTimeout(timer);
    parent.removeEventListener('abort', onParentAbort);
    signal.onabort = null;
    probe.abort();
  }
}

export async function probeSiteSpeeds(
  sites: readonly { url: string }[],
  { signal, onResult, concurrency = 4, timeoutMs = 10_000 }: ProbeOptions,
): Promise<void> {
  let next = 0;
  async function worker() {
    while (!signal.aborted && next < sites.length) {
      const index = next++;
      const result = await probeSite(sites[index].url, signal, timeoutMs);
      if (!signal.aborted) onResult(index, result);
    }
  }
  const count = Math.min(sites.length, 4, Math.max(1, Math.floor(concurrency)));
  await Promise.all(Array.from({ length: count }, worker));
}
