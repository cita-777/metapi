import { createBackgroundErrorReporter } from '../shared/errors.js';
import type { BackgroundTask } from './backgroundTaskService.js';
import {
  isTerminalBackgroundTask,
  type BackgroundTaskCursor,
  type BackgroundTaskEvent,
  type BackgroundTaskLogEntry,
} from './shared/backgroundTaskEvents.js';

const reportListenerFailure = createBackgroundErrorReporter('BackgroundTaskListener');

export type BackgroundTaskSubscriptionOptions = BackgroundTaskCursor & {
  signal?: AbortSignal;
  onComplete?: () => void;
};

type Observer = {
  push: (snapshot: BackgroundTask) => void;
  close: () => void;
};

function deliver(callback: () => void) {
  try {
    const result: unknown = callback();
    if (result instanceof Promise) void result.catch(reportListenerFailure);
  } catch (error) {
    reportListenerFailure(error);
  }
}

export class BackgroundTaskSubscriptions {
  private readonly listeners = new Map<string, Set<Observer>>();

  constructor(private readonly read: (taskId: string) => BackgroundTask | null) {}

  get size(): number {
    let count = 0;
    for (const tasks of this.listeners.values()) count += tasks.size;
    return count;
  }

  publish(task: BackgroundTask) {
    const listeners = this.listeners.get(task.id);
    if (listeners) for (const observer of [...listeners]) observer.push(task);
  }

  shutdown() {
    for (const listeners of [...this.listeners.values()]) {
      for (const observer of [...listeners]) observer.close();
    }
  }

  observe(
    taskId: string,
    listener: (task: BackgroundTask | null) => void,
    { signal, onComplete }: Pick<BackgroundTaskSubscriptionOptions, 'signal' | 'onComplete'> = {},
  ): () => void {
    const listeners = this.listeners.get(taskId) ?? new Set<Observer>();
    let closed = false;
    let busy = true;
    let revision = 0;
    let pending: BackgroundTask | undefined;

    const close = () => {
      if (closed) return;
      closed = true;
      pending = undefined;
      signal?.removeEventListener('abort', close);
      listeners.delete(observer);
      if (listeners.size === 0) this.listeners.delete(taskId);
      if (onComplete) deliver(onComplete);
    };

    // 快照包含整个日志窗口。读初值或回调重入期间只需保留最高版本，避免无界排队。
    function drain() {
      busy = true;
      while (!closed && pending) {
        const current = pending;
        pending = undefined;
        revision = current.revision;
        deliver(() => listener(current));
        if (isTerminalBackgroundTask(current.status)) close();
      }
      busy = false;
    }

    const observer = {
      close,
      push(task: BackgroundTask) {
        if (closed || task.revision <= (pending?.revision ?? revision)) return;
        pending = task;
        if (!busy) drain();
      },
    };

    listeners.add(observer);
    this.listeners.set(taskId, listeners);
    if (signal?.aborted) {
      close();
      return close;
    }
    signal?.addEventListener('abort', close, { once: true });
    let current: BackgroundTask | null;
    try {
      current = this.read(taskId);
    } catch (error) {
      close();
      throw error;
    }
    if (current) observer.push(current);
    if (pending) {
      drain();
    } else if (!closed) {
      deliver(() => listener(null));
      close();
    }
    return close;
  }

  subscribeLogs(taskId: string, listener: (entry: BackgroundTaskLogEntry) => void): () => void {
    // 原有接口只观察新增日志，不重放注册前的历史。
    let initial = true;
    return this.subscribe(taskId, event => {
      if (!initial && event.type === 'snapshot') {
        for (const entry of event.logs) deliver(() => listener(entry));
      }
      initial = false;
    });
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
      // 超前游标不可信，回到服务端当前窗口。相同版本仍可单独补日志或确认终态。
      if (seq > task.lastLogSeq) seq = 0;
      if (task.revision === revision && seq === task.lastLogSeq && !isTerminalBackgroundTask(task.status)) return;
      const logGap = task.firstLogSeq !== null && task.firstLogSeq > seq + 1;
      const missing = logs.filter(log => log.seq > seq);
      revision = task.revision;
      seq = task.lastLogSeq;
      return listener({ type: 'snapshot', snapshot, logs: missing, logGap });
    }, options);
  }
}
