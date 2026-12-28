import { randomUUID } from 'node:crypto';
import { db, schema } from '../db/index.js';
import { nowIso } from '../shared/dateTime.js';
import { createBackgroundErrorReporter } from '../shared/errors.js';
import { taskDisplayResult, taskDisplayText, taskErrorText } from './backgroundTaskPresentation.js';
import { BackgroundTaskSubscriptions, type BackgroundTaskSubscriptionOptions } from './backgroundTaskSubscriptions.js';
import { sendNotification } from './notifyService.js';
import {
  BACKGROUND_TASK_LOG_LIMIT,
  isTerminalBackgroundTask,
  type BackgroundTaskEvent,
  type BackgroundTaskLogEntry,
  type BackgroundTaskSnapshot,
} from '../../shared/backgroundTaskEvents.js';

export type { BackgroundTaskSubscriptionOptions } from './backgroundTaskSubscriptions.js';
export type {
  BackgroundTaskCursor,
  BackgroundTaskEvent,
  BackgroundTaskLogEntry,
  BackgroundTaskSnapshot,
  BackgroundTaskStatus,
} from '../../shared/backgroundTaskEvents.js';

export type BackgroundTask = BackgroundTaskSnapshot & {
  dedupeKey: string | null;
  expiresAtMs: number;
  logs: BackgroundTaskLogEntry[];
};

type TaskMessageTemplate = string | ((task: BackgroundTask) => string);

type BackgroundTaskStartOptions = {
  type: string;
  title: string;
  dedupeKey?: string;
  keepMs?: number;
  notifyOnSuccess?: boolean;
  notifyOnFailure?: boolean;
  successTitle?: TaskMessageTemplate;
  failureTitle?: TaskMessageTemplate;
  successMessage?: TaskMessageTemplate;
  /** 已提交的操作有未完成的步骤时，保留结果并以警告级别报告。 */
  warningMessage?: TaskMessageTemplate;
  failureMessage?: TaskMessageTemplate;
};

const TASK_TTL_MS = 6 * 60 * 60 * 1000;
const reportTaskFailure = createBackgroundErrorReporter('BackgroundTask');
const tasks = new Map<string, BackgroundTask>();
const dedupeTaskIds = new Map<string, string>();
const subscriptions = new BackgroundTaskSubscriptions(getBackgroundTask);

function resolveTaskMessage(template: TaskMessageTemplate | undefined, task: BackgroundTask, fallback: string): string {
  try {
    const message = typeof template === 'function' ? template(task) : template;
    return taskDisplayText(message?.trim() || fallback);
  } catch {
    console.warn(`[BackgroundTask] 任务 ${task.id} 的消息模板执行失败`);
    return fallback;
  }
}

type TaskUpdate =
  | { status: 'running'; startedAt: string; message: string }
  | Pick<BackgroundTask, 'logs' | 'firstLogSeq' | 'lastLogSeq' | 'logsTruncated'>
  | (Pick<BackgroundTask, 'message' | 'warning' | 'error' | 'result' | 'expiresAtMs'> & {
    status: 'succeeded' | 'failed';
    finishedAt: string;
  });

// 只在提交时取最新版本。模板和监听器均可能同步追加日志，不能回写之前读到的整份快照。
function commitTaskUpdate(taskId: string, patch: TaskUpdate): BackgroundTask | null {
  const current = tasks.get(taskId);
  if (!current || isTerminalBackgroundTask(current.status)) return null;
  const next = Object.freeze({
    ...current,
    ...patch,
    revision: current.revision + 1,
    updatedAt: 'finishedAt' in patch ? patch.finishedAt : nowIso(),
  });
  tasks.set(taskId, next);
  subscriptions.publish(next, current.lastLogSeq);
  return next;
}

export function appendBackgroundTaskLog(taskId: string, message: string): BackgroundTaskLogEntry | null {
  const task = tasks.get(taskId);
  if (!task || isTerminalBackgroundTask(task.status) || !message.trim()) return null;

  const entry = Object.freeze({
    seq: task.lastLogSeq + 1,
    message: taskDisplayText(message.trim()),
    createdAt: nowIso(),
  });
  const logs = [...task.logs, entry].slice(-BACKGROUND_TASK_LOG_LIMIT);
  Object.freeze(logs);
  commitTaskUpdate(taskId, {
    logs,
    firstLogSeq: logs[0].seq,
    lastLogSeq: entry.seq,
    logsTruncated: logs[0].seq > 1,
  });
  return entry;
}

/** 初始快照、终态或 not_found 可在返回退订函数之前同步送达。 */
export function subscribeToBackgroundTask(
  taskId: string,
  listener: (event: BackgroundTaskEvent) => void,
  options?: BackgroundTaskSubscriptionOptions,
): () => void {
  return subscriptions.subscribe(taskId, listener, options);
}

export function subscribeToBackgroundTaskLogs(
  taskId: string,
  listener: (entry: BackgroundTaskLogEntry) => void,
): () => void {
  return subscriptions.subscribeLogs(taskId, listener);
}

type EventLevel = 'info' | 'warning' | 'error';

async function appendTaskEvent(level: EventLevel, title: string, task: BackgroundTask) {
  try {
    await db.insert(schema.events).values({
      type: 'status',
      title,
      message: task.message,
      level,
      relatedType: 'task',
      createdAt: task.updatedAt,
    }).run();
  } catch {
    console.warn(`[BackgroundTask] 任务 ${task.id} 的事件写入失败`);
  }
}

async function notifyTask(level: EventLevel, title: string, task: BackgroundTask) {
  try {
    const result = await sendNotification(title, task.message, level);
    if (!result.failed) return;
  } catch {
    // 投递异常与按渠道返回的失败使用同一条脱敏诊断。
  }
  console.warn(`[BackgroundTask] 任务 ${task.id} 的通知投递失败`);
}

// 批量任务失败时可显式附带已提交的结果。只读自有数据属性，避免执行异常对象上的访问器。
function readFailureResult(error: unknown): unknown {
  if (!error || typeof error !== 'object') return null;
  try {
    const result: unknown = Object.getOwnPropertyDescriptor(error, 'taskResult')?.value;
    if (!result || typeof result !== 'object') return null;
    const prototype = Object.getPrototypeOf(result);
    return Array.isArray(result) || prototype === Object.prototype || prototype === null ? result : null;
  } catch {
    return null;
  }
}

async function runTask(initialTask: BackgroundTask, options: BackgroundTaskStartOptions, runner: () => Promise<unknown>) {
  const { id, title } = initialTask;
  commitTaskUpdate(id, { status: 'running', startedAt: nowIso(), message: `${title} 正在执行` });

  let result: unknown;
  let error: string | null = null;
  try {
    result = await runner();
  } catch (cause) {
    error = taskErrorText(cause);
    result = readFailureResult(cause);
  }

  const current = tasks.get(id);
  if (!current || isTerminalBackgroundTask(current.status)) return;
  const outcome = {
    status: error ? 'failed' as const : 'succeeded' as const,
    result: taskDisplayResult(result),
    error,
  };
  const fallback = error ? `${title} 失败：${error}` : `${title} 已完成`;
  const draft = Object.freeze({ ...current, ...outcome, finishedAt: nowIso(), message: fallback });
  const warning = error ? null : resolveTaskMessage(options.warningMessage, draft, '') || null;
  const level = error ? 'error' : warning ? 'warning' : 'info';
  const eventTitle = warning ? `${title} 部分完成` : error
    ? resolveTaskMessage(options.failureTitle, draft, `${title} 失败`)
    : resolveTaskMessage(options.successTitle, draft, fallback);
  const message = warning || resolveTaskMessage(error ? options.failureMessage : options.successMessage, draft, fallback);

  const dedupeKey = options.dedupeKey?.trim();
  if (dedupeKey && dedupeTaskIds.get(dedupeKey) === id) dedupeTaskIds.delete(dedupeKey);
  const task = commitTaskUpdate(id, {
    ...outcome,
    finishedAt: nowIso(),
    warning,
    message,
    expiresAtMs: Date.now() + taskRetentionMs(options),
  });
  if (!task) return;
  void appendTaskEvent(level, eventTitle, task);
  if (error ? options.notifyOnFailure ?? true : options.notifyOnSuccess) {
    void notifyTask(level, eventTitle, task);
  }
}

function taskRetentionMs(options: BackgroundTaskStartOptions): number {
  const keepMs = options.keepMs ?? TASK_TTL_MS;
  return Number.isFinite(keepMs) ? Math.max(60_000, keepMs) : TASK_TTL_MS;
}

// 在写入和查询时淘汰，不为任务或订阅维持周期计时器。执行中的写操作不能因到期丢失去重键。
function cleanupExpiredTasks() {
  const now = Date.now();
  for (const [taskId, task] of tasks) {
    if (isTerminalBackgroundTask(task.status) && task.expiresAtMs <= now) tasks.delete(taskId);
  }
}

export function startBackgroundTask(
  options: BackgroundTaskStartOptions,
  runner: () => Promise<unknown>,
): { task: BackgroundTask; reused: boolean } {
  cleanupExpiredTasks();
  const dedupeKey = options.dedupeKey?.trim() || '';
  if (dedupeKey) {
    const existing = getRunningTaskByDedupeKey(dedupeKey);
    if (existing) return { task: existing, reused: true };
  }

  const createdAt = nowIso();
  const title = taskDisplayText(options.title);
  const task: BackgroundTask = {
    id: randomUUID(),
    revision: 1,
    type: taskDisplayText(options.type),
    title,
    status: 'pending',
    message: `${title} 已开始执行`,
    warning: null,
    error: null,
    result: null,
    dedupeKey: dedupeKey ? taskDisplayText(dedupeKey) : null,
    createdAt,
    updatedAt: createdAt,
    startedAt: null,
    finishedAt: null,
    expiresAtMs: Date.now() + taskRetentionMs(options),
    logs: [],
    firstLogSeq: null,
    lastLogSeq: 0,
    logsTruncated: false,
  };

  Object.freeze(task.logs);
  tasks.set(task.id, Object.freeze(task));
  if (dedupeKey) dedupeTaskIds.set(dedupeKey, task.id);

  void appendTaskEvent('info', `${title}已开始`, task);
  void runTask(task, { ...options, dedupeKey }, runner).catch(reportTaskFailure);
  return { task, reused: false };
}

export function getBackgroundTask(taskId: string): BackgroundTask | null {
  const task = tasks.get(taskId);
  if (task && isTerminalBackgroundTask(task.status) && task.expiresAtMs <= Date.now()) {
    tasks.delete(taskId);
    return null;
  }
  return task ?? null;
}

export function listBackgroundTasks(limit = 50, types?: readonly string[]): BackgroundTask[] {
  cleanupExpiredTasks();
  const safeLimit = Number.isFinite(limit) ? Math.max(1, Math.min(200, Math.trunc(limit))) : 50;
  return Array.from(tasks.values())
    .filter((task) => !types || types.includes(task.type))
    .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt))
    .slice(0, safeLimit);
}

export function getRunningTaskByDedupeKey(key: string): BackgroundTask | null {
  const taskId = dedupeTaskIds.get(key.trim());
  return taskId ? tasks.get(taskId) ?? null : null;
}

export type BackgroundTaskWaitOptions = { signal?: AbortSignal; timeoutMs?: number };

export function waitForBackgroundTaskCompletion(
  taskId: string,
  options: BackgroundTaskWaitOptions | number = {},
): Promise<BackgroundTask | null> {
  // 旧调用方可继续传轮询间隔，等待不再使用它。
  const { signal, timeoutMs } = typeof options === 'number' ? {} : options;
  return new Promise((resolve, reject) => {
    let finished: BackgroundTask | null = null;
    let timedOut = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const unsubscribe = subscriptions.observe(taskId, task => {
      if (!task || isTerminalBackgroundTask(task.status)) {
        finished = task;
        return;
      }
      if (timer) return;
      // 沿用原先任务到期时等待返回 null 的边界，避免卡住设置写队列。执行器和去重键继续保留。
      const waitMs = timeoutMs ?? Math.max(1, task.expiresAtMs - Date.now());
      if (waitMs > 0) {
        timer = setTimeout(() => {
          timedOut = true;
          unsubscribe();
        }, Math.min(waitMs, 2_147_483_647)).unref();
      }
    }, {
      signal,
      onComplete() {
        clearTimeout(timer);
        if (signal?.aborted) reject(signal.reason);
        else if (timedOut && timeoutMs !== undefined) reject(new DOMException('等待后台任务超时', 'TimeoutError'));
        else resolve(finished);
      },
    });
  });
}

export function shutdownBackgroundTaskSubscriptions() {
  subscriptions.shutdown();
}

export function __getBackgroundTaskSubscriberCountForTests() {
  return subscriptions.size;
}

export function summarizeCheckinResults(results: Array<{ result?: any }>): { total: number; success: number; skipped: number; failed: number } {
  const summary = { total: results.length, success: 0, skipped: 0, failed: 0 };
  for (const item of results) {
    const status = item.result?.status;
    if (status === 'skipped' || item.result?.skipped) {
      summary.skipped += 1;
      continue;
    }
    if (item.result?.success) {
      summary.success += 1;
      continue;
    }
    summary.failed += 1;
  }
  return summary;
}

export function __resetBackgroundTasksForTests() {
  shutdownBackgroundTaskSubscriptions();
  tasks.clear();
  dedupeTaskIds.clear();
}
