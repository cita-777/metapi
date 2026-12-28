import {
  isTerminalBackgroundTask,
  type BackgroundTaskCursor,
  type BackgroundTaskEvent,
  type BackgroundTaskLogEntry,
} from '../../shared/backgroundTaskEvents.js';
import { createBackgroundErrorReporter } from '../shared/errors.js';
import type { BackgroundTask } from './backgroundTaskService.js';

const reportListenerFailure = createBackgroundErrorReporter('BackgroundTaskListener');

export type BackgroundTaskSubscriptionOptions = BackgroundTaskCursor & {
  signal?: AbortSignal;
  onComplete?: () => void;
};

type Observer = {
  initialLogSeq?: number;
  push: (snapshot: BackgroundTask) => void;
  close: () => void;
};

// 保留同步回调的立即交付语义，只有异步写入才需要暂停该订阅。
function deliver(callback: () => unknown): Promise<unknown> | undefined {
  try {
    const result = callback();
    if (result && typeof result === 'object' && 'then' in result) {
      return Promise.resolve(result).catch(reportListenerFailure);
    }
  } catch (error) {
    reportListenerFailure(error);
  }
}

export class BackgroundTaskSubscriptions {
  private readonly listeners = new Map<string, Set<Observer>>();
  private shuttingDown = false;

  constructor(private readonly read: (taskId: string) => BackgroundTask | null) {}

  get size(): number {
    let count = 0;
    for (const observers of this.listeners.values()) count += observers.size;
    return count;
  }

  publish(task: BackgroundTask, previousLogSeq?: number) {
    const listeners = this.listeners.get(task.id);
    if (!listeners) return;
    const observers = [...listeners];
    // 旧监听可能同步追加下一条日志，必须在调用它之前固定所有正在读初值的订阅的起点。
    for (const observer of observers) observer.initialLogSeq ??= previousLogSeq;
    for (const observer of observers) observer.push(task);
  }

  shutdown() {
    if (this.shuttingDown) return;
    this.shuttingDown = true;
    try {
      for (const listeners of this.listeners.values()) {
        for (const observer of listeners) observer.close();
      }
    } finally {
      this.shuttingDown = false;
    }
  }

  observe(
    taskId: string,
    listener: (task: BackgroundTask | null, initialLogSeq: number) => unknown,
    { signal, onComplete }: Pick<BackgroundTaskSubscriptionOptions, 'signal' | 'onComplete'> = {},
  ): () => void {
    if (this.shuttingDown || signal?.aborted) {
      if (onComplete) deliver(onComplete);
      return () => {};
    }
    const listeners = this.listeners.get(taskId) ?? new Set<Observer>();
    let closed = false;
    let busy = true;
    let revision = 0;
    let progress: BackgroundTask | undefined;
    let terminal: BackgroundTask | null | undefined;

    const close = () => {
      if (closed) return;
      closed = true;
      progress = undefined;
      terminal = undefined;
      signal?.removeEventListener('abort', close);
      listeners.delete(observer);
      if (listeners.size === 0) this.listeners.delete(taskId);
      if (onComplete) deliver(onComplete);
    };

    // 每个读者独立串行写入。阻塞时只保留最新进度（含完整日志窗口）和其后的唯一终态。
    async function drain() {
      busy = true;
      while (!closed && (progress || terminal !== undefined)) {
        const current = progress ?? terminal ?? null;
        progress = undefined;
        if (current) revision = current.revision;
        const delivery = deliver(() => listener(current, observer.initialLogSeq ?? 0));
        if (delivery) await delivery;
        if (!current || isTerminalBackgroundTask(current.status)) close();
      }
      busy = false;
    }

    const observer: Observer = {
      close,
      push(task) {
        if (closed || terminal !== undefined || task.revision <= (progress?.revision ?? revision)) return;
        if (isTerminalBackgroundTask(task.status)) {
          // 初值尚未交付时，直接用终态补齐日志，无需先发过期的运行中快照。
          if (!revision) progress = undefined;
          terminal = task;
        } else {
          progress = task;
        }
        if (!busy) void drain();
      },
    };

    listeners.add(observer);
    this.listeners.set(taskId, listeners);
    signal?.addEventListener('abort', close, { once: true });
    let current: BackgroundTask | null;
    try {
      current = this.read(taskId);
    } catch (error) {
      close();
      throw error;
    }
    observer.initialLogSeq ??= current?.lastLogSeq ?? 0;
    if (current) observer.push(current);
    else if (!progress && !terminal) terminal = null;
    void drain();
    return close;
  }

  subscribeLogs(taskId: string, listener: (entry: BackgroundTaskLogEntry) => void): () => void {
    let seq: number | undefined;
    let closed = false;
    return this.observe(taskId, (task, initialLogSeq) => {
      if (!task) return;
      const logs = task.logs;
      let index = 0;
      function next(): Promise<unknown> | undefined {
        while (!closed && index < logs.length) {
          const entry = logs[index++];
          if (entry.seq <= (seq ?? initialLogSeq)) continue;
          seq = entry.seq;
          const delivery = deliver(() => listener(entry));
          if (delivery) return delivery.then(next);
        }
      }
      return next();
    }, { onComplete: () => { closed = true; } });
  }

  subscribe(
    taskId: string,
    listener: (event: BackgroundTaskEvent) => void,
    options: BackgroundTaskSubscriptionOptions = {},
  ): () => void {
    let revision = options.sinceRevision ?? 0;
    let seq = options.sinceLogSeq ?? 0;
    return this.observe(taskId, task => {
      if (!task) return listener({ type: 'not_found', taskId });

      const { dedupeKey, expiresAtMs, logs, ...snapshot } = task;
      // 先判断游标是否一致，再纠正超前游标，避免无日志时误判为已经同步。
      if (task.revision === revision && seq === task.lastLogSeq && !isTerminalBackgroundTask(task.status)) return;
      if (seq > task.lastLogSeq) seq = 0;
      const logGap = task.firstLogSeq !== null && task.firstLogSeq > seq + 1;
      const missing = logs.filter(log => log.seq > seq);
      revision = task.revision;
      seq = task.lastLogSeq;
      return listener({ type: 'snapshot', snapshot, logs: missing, logGap });
    }, options);
  }
}
