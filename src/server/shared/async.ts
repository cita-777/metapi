export async function sleep(ms: number): Promise<void> {
  await new Promise((resolve) => setTimeout(resolve, ms));
}

/** fetch 返回响应头后可能释放内部的中止监听。正文已锁定时，由持有 reader 的一方负责停止读取。 */
export function cancelReaderOnAbort(
  reader: Pick<ReadableStreamDefaultReader<Uint8Array>, 'cancel' | 'closed'>,
  signal?: AbortSignal,
) {
  if (!signal) return;
  const abort = () => { void reader.cancel(signal.reason).catch(() => undefined); };
  if (signal.aborted) return abort();
  signal.addEventListener('abort', abort, { once: true });
  const detach = () => signal.removeEventListener('abort', abort);
  void reader.closed.then(detach, detach);
}

export async function mapWithConcurrency<T, R>(
  items: readonly T[],
  concurrency: number,
  worker: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  const safeConcurrency = Math.max(1, Math.min(items.length, Math.trunc(concurrency || 1)));
  const results = new Array<R>(items.length);
  let nextIndex = 0;

  const runWorker = async () => {
    while (true) {
      const currentIndex = nextIndex;
      nextIndex += 1;
      if (currentIndex >= items.length) return;
      results[currentIndex] = await worker(items[currentIndex], currentIndex);
    }
  };

  await Promise.all(Array.from({ length: safeConcurrency }, () => runWorker()));
  return results;
}

export async function withTimeout<T>(
  fn: () => Promise<T>,
  timeoutMs: number,
  timeoutMessage: string,
  options: { onLateSettlement?: () => void; unref?: boolean } = {},
): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | null = null;
  let timedOut = false;
  try {
    const operation = Promise.resolve(fn());
    if (options.onLateSettlement) {
      // 超时不会取消请求，迟到的结果仍需调用方清理。
      const onSettled = () => {
        if (timedOut) options.onLateSettlement?.();
      };
      operation.then(onSettled, onSettled);
    }
    return await Promise.race([
      operation,
      new Promise<T>((_, reject) => {
        timer = setTimeout(() => {
          timedOut = true;
          reject(new Error(timeoutMessage));
        }, timeoutMs);
        if (options.unref) timer.unref();
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}
