export { mapWithConcurrency } from '../../shared/async.js';

/** 每次调用创建一条独立队列。失败返回给发起方，后续操作仍按提交顺序执行。 */
export function createSerialQueue() {
  let tail = Promise.resolve();
  return <T>(run: () => T | Promise<T>): Promise<T> => {
    const result = tail.then(run);
    tail = result.then(() => undefined, () => undefined);
    return result;
  };
}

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
