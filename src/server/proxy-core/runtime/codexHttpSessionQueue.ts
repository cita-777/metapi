import { awaitRequestOperation, combineRequestSignal } from '../logicalRequestLifecycle.js';

const codexHttpSessionQueues = new Map<string, Promise<void>>();

export async function runCodexHttpSessionTask<T>(
  sessionId: string,
  task: () => Promise<T>,
  signal?: AbortSignal,
): Promise<T> {
  const requestSignal = combineRequestSignal(signal);
  requestSignal?.throwIfAborted();
  const normalizedSessionId = sessionId.trim();
  if (!normalizedSessionId) {
    return task();
  }

  const previous = codexHttpSessionQueues.get(normalizedSessionId) || Promise.resolve();
  const run = previous.then(() => {
    requestSignal?.throwIfAborted();
    return task();
  });
  const tail = run.then(() => undefined, () => undefined).finally(() => {
    if (codexHttpSessionQueues.get(normalizedSessionId) === tail) {
      codexHttpSessionQueues.delete(normalizedSessionId);
    }
  });
  codexHttpSessionQueues.set(normalizedSessionId, tail);
  return awaitRequestOperation(() => run, requestSignal);
}

export function resetCodexHttpSessionQueue(): void {
  codexHttpSessionQueues.clear();
}
