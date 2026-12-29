import {
  backgroundTaskEventSchema,
  backgroundTaskWatchSchema,
  isTerminalBackgroundTask,
  type BackgroundTaskLogEntry,
  type BackgroundTaskSnapshot,
} from '../../shared/backgroundTaskEvents.js';
import { clearAuthSessionIfCurrent, getAuthSession, isCurrentAuthSession, type AuthSession } from '../authSession.js';

export class TaskUnverifiedError extends Error {
  constructor() {
    super('暂时无法确认任务结果，请刷新核实，勿重复提交');
  }
}

type WatchOptions = {
  signal?: AbortSignal | null;
  onSnapshot?: (snapshot: BackgroundTaskSnapshot) => void;
  onLogs?: (logs: BackgroundTaskLogEntry[], gap: boolean) => void;
};

type ReadEvents = (
  input: { taskId: string; sinceRevision: number; sinceLogSeq: number },
  session: AuthSession,
  signal: AbortSignal,
  receive: (event: string, data: string) => boolean,
) => Promise<void>;

// 给同源的普通管理请求留出连接。排队期间完成的任务会在订阅时收到终态。
const sessions = new WeakMap<AuthSession, { active: number; queue: Set<() => void> }>();

function aborted() {
  return new DOMException('请求已取消', 'AbortError');
}

async function withSlot<T>(session: AuthSession, signal: AbortSignal, run: () => Promise<T>): Promise<T> {
  if (signal.aborted) throw aborted();
  const pool = sessions.get(session) ?? { active: 0, queue: new Set<() => void>() };
  sessions.set(session, pool);
  if (pool.active >= 4) {
    await new Promise<void>((resolve, reject) => {
      const cancel = () => { pool.queue.delete(start); reject(aborted()); };
      const start = () => {
        signal.removeEventListener('abort', cancel);
        pool.queue.delete(start);
        resolve();
      };
      pool.queue.add(start);
      signal.addEventListener('abort', cancel, { once: true });
    });
  } else {
    pool.active++;
  }
  try {
    return await run();
  } finally {
    const next = pool.queue.values().next().value;
    if (next) next();
    else pool.active--;
  }
}

export function reconnectDelay(ms: number, signal: AbortSignal) {
  return new Promise<void>((resolve, reject) => {
    const cancel = () => { clearTimeout(timer); reject(aborted()); };
    const timer = setTimeout(() => { signal.removeEventListener('abort', cancel); resolve(); }, ms);
    signal.addEventListener('abort', cancel, { once: true });
  });
}

export function createTaskWatcher(read: ReadEvents) {
  return (taskId: string, options: WatchOptions = {}): Promise<BackgroundTaskSnapshot> => {
    const session = getAuthSession();
    const signal = options.signal ? AbortSignal.any([session.signal, options.signal]) : session.signal;
    const check = () => {
      if (signal.aborted || !isCurrentAuthSession(session)) throw aborted();
    };
    return withSlot(session, signal, async () => {
      if (!backgroundTaskWatchSchema.safeParse({ taskId }).success) throw new TaskUnverifiedError();
      let sinceRevision = 0;
      let sinceLogSeq = 0;
      let terminal: BackgroundTaskSnapshot | undefined;
      const backoff = [500, 1500, 3000];
      for (let attempt = 0; ; attempt++) {
        check();
        const idle = new AbortController();
        let timer: ReturnType<typeof setTimeout> | undefined;
        const heartbeat = () => {
          clearTimeout(timer);
          timer = setTimeout(() => idle.abort(), 45_000);
        };
        heartbeat();
        try {
          const streamSignal = AbortSignal.any([signal, idle.signal]);
          await read({ taskId, sinceRevision, sinceLogSeq }, session, streamSignal, (event, data) => {
            check();
            heartbeat();
            if (event === 'connected' || event === 'ping') return false;
            if (event === 'return') return true;
            if (event === 'serialized-error') {
              const status = JSON.parse(data)?.data?.httpStatus;
              if (status === 401 || status === 403) clearAuthSessionIfCurrent(session);
              throw new TaskUnverifiedError();
            }
            if (event !== 'message') throw new TaskUnverifiedError();
            const parsed = backgroundTaskEventSchema.safeParse(JSON.parse(data));
            if (!parsed.success || parsed.data.type === 'not_found') throw new TaskUnverifiedError();
            const { snapshot, logs, logGap } = parsed.data;
            if (snapshot.id !== taskId) throw new TaskUnverifiedError();
            // 同一版本可能补发日志。旧快照不能回滚状态，也不能让重复的缺口清掉已收日志。
            const fresh = logs.filter(log => log.seq > sinceLogSeq);
            if (fresh.length) {
              const gap = fresh[0].seq > sinceLogSeq + 1;
              if (gap && !logGap) return true; // 未声明截断，从上一个连续游标补读。
              sinceLogSeq = fresh[fresh.length - 1].seq;
              options.onLogs?.(fresh, gap);
              check();
            }
            if (snapshot.revision <= sinceRevision) return false;
            if (isTerminalBackgroundTask(snapshot.status) && snapshot.lastLogSeq > sinceLogSeq) return true;
            sinceRevision = snapshot.revision;
            options.onSnapshot?.(snapshot);
            check();
            if (!isTerminalBackgroundTask(snapshot.status)) return false;
            terminal = snapshot;
            return true;
          });
          check();
          if (terminal) return terminal;
        } catch (error) {
          check();
          if (error instanceof TaskUnverifiedError || error instanceof SyntaxError) throw new TaskUnverifiedError();
        } finally {
          clearTimeout(timer);
        }
        // 断流和 tRPC 的 return 都只说明传输结束，重连只读订阅，绝不重放启动命令。
        if (attempt >= backoff.length) throw new TaskUnverifiedError();
        await reconnectDelay(backoff[attempt], signal);
      }
    });
  };
}
