import { useEffect, useId, useRef, useState } from 'react';
import { api, ApiError, type ApiRequestOptions } from '../../../../api';
import { getAuthSession, isCurrentAuthSession } from '../../../../authSession';
import { isAbortError } from '../../../../components/useAsyncResource';
import { toast, type FailedThing } from '@/components/ui/toast';
import { useDomainResource, invalidateDomains, type DomainId } from '@/app/domainResources';
import { useTaskScope } from '@/app/taskEvents';
import type { WaitForTask } from '../../../../domain/commandResult';
import { commandFailures } from '../management/resourceQueries';
import type { EventQuery, AnnouncementQuery, RecordKind } from '../../../../../shared/adminDataContract.js';

export { api };
export const operationsDomains: DomainId[] = ['settings', 'sites', 'accounts', 'tokens', 'routes', 'models', 'downstreamKeys', 'oauth', 'checkin', 'events', 'announcements', 'usage'];
export function useRuntimeSettings() { return useDomainResource(['settings'], (signal) => api.getOperationsSettings({ signal })); }
export function useCheckinLogs(query: Parameters<typeof api.listCheckinLogs>[0]) { return useDomainResource(['checkin'], (signal) => api.listCheckinLogs({ ...query, includeDetached: true }, { signal }), { resourceKey: JSON.stringify(query) }); }
export function useEvents(query: EventQuery) { return useDomainResource(['events'], (signal) => api.getEventsQuery(query, { signal }), { resourceKey: JSON.stringify(query) }); }
export function useAnnouncements(query: AnnouncementQuery) { return useDomainResource(['announcements'], (signal) => api.getAnnouncementsQuery(query, { signal }), { resourceKey: JSON.stringify(query) }); }

const pendingReads = new Set<string>();
/** 同一会话下，连续点开同一条只提交一次。即使回执丢失，也重新读取实际状态。 */
export async function markRead(kind: RecordKind, id: number) {
  const session = getAuthSession();
  const key = [session.generation, kind, id].join('/');
  if (pendingReads.has(key)) return;
  pendingReads.add(key);
  try {
    await api.markRecordsRead(kind, [id], { signal: session.signal });
  } catch { /* 不打断阅读。 */ }
  finally {
    pendingReads.delete(key);
    if (isCurrentAuthSession(session)) invalidateDomains([kind], session);
  }
}
export function useBackup() { return useDomainResource(['settings'], (signal) => api.getOperationsWebdav({ signal })); }

function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('服务器操作结果无效');
  return value as Record<string, unknown>;
}

/** 当前批次的异常和此前已核实的逐项结果一起展示。 */
export class InterruptedBatch extends Error {
  readonly details: FailedThing[];
  constructor(cause: unknown, progress: string, failedItems: { name: string; message: string }[]) {
    super(cause instanceof Error ? cause.message : '操作失败', { cause });
    this.details = [{ error: progress }, ...commandFailures({ failedItems })];
  }
}

/**
 * 成功用浮动提示，失败原因留在 `error` 由页面显示；`notice` 只在等待后台任务时有值。
 * 列表页传 floating：进度、结果和原因都用同一条浮动提示，列表不会被推下去，离开页面也会做完。
 */
export function useOperationsAction({ floating = false } = {}) {
  const slot = useId();
  const observe = useTaskScope();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const controller = useRef<AbortController | null>(null);
  const mounted = useRef(false);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      if (!floating) controller.current?.abort();
    };
  }, [floating]);
  /**
   * `label` 是成功后的提示，优先于服务器返回的说明；传空字符串则不提示。`say` 用来说明做到哪一步。
   * 有几项没做成时返回 `failedItems`，这时的 `message` 是失败提示的标题。
   */
  const run = async (operation: (options: ApiRequestOptions, say: (progress: string) => void, wait: WaitForTask) => Promise<unknown>, domains: DomainId[] = ['settings'], label?: string): Promise<unknown> => {
    if (controller.current) return undefined;
    const pending = new AbortController();
    controller.current = pending;
    const session = getAuthSession();
    const signal = AbortSignal.any([pending.signal, session.signal]);
    const tasks = observe(session, signal, domains, floating ? slot : undefined);
    const current = () => !signal.aborted && isCurrentAuthSession(session);
    let working = false;
    const say = (progress: string) => {
      if (!current()) return;
      working = true;
      if (floating) toast.working(progress, { id: slot });
      else setNotice(progress);
    };
    const succeed = (message?: string) => {
      const text = label ?? message ?? '操作已完成';
      if (text) toast.success(text, floating ? { id: slot } : undefined);
      else if (floating && working) toast.close(slot);
    };
    const fail = (reason: string | Error, failures?: readonly FailedThing[]) => {
      if (floating) toast.failed(reason, failures, { id: slot });
      else setError(reason instanceof Error ? reason.message : reason);
    };
    setBusy(true); setError(''); setNotice('');
    if (floating) toast.closeFailed(slot);
    try {
      const response = await operation({ signal }, say, tasks.wait);
      if (!current()) return undefined;
      const result = record(response);
      const taskId = result.jobId ?? result.taskId;
      if (typeof taskId === 'string' || result.queued === true) {
        say(typeof result.message === 'string' ? result.message : '任务已开始，正在等待结果…');
        const detail = await tasks.wait(taskId);
        if (!current()) return undefined;
        const summary = detail.summary && typeof detail.summary === 'object' ? record(detail.summary) : detail;
        if (typeof summary.failed === 'number' && summary.failed > 0) fail(`任务完成，失败 ${summary.failed} 项，请查看记录与逐项原因`);
        else succeed();
        return mounted.current ? response : undefined;
      }
      if (!tasks.watching) invalidateDomains(domains, session);
      const message = typeof result.message === 'string' ? result.message : undefined;
      if (Array.isArray(result.failedItems) && result.failedItems.length > 0) fail(message ?? `部分操作失败：${result.failedItems.length} 项`, commandFailures(result));
      else if (result.success === false) fail(message ?? '部分操作未完成，请查看结果');
      else succeed(message);
      // 已经离开页面，结果说明过就够了，不再接着做页面上的事。
      return mounted.current ? response : undefined;
    } catch (error) {
      if (!current()) return undefined;
      const batch = error instanceof InterruptedBatch ? error : undefined;
      const failure = batch ? batch.cause : error;
      if (isAbortError(failure)) {
        if (floating && working) toast.close(slot);
        return undefined;
      }
      if (tasks.requestVerification(failure, batch?.details) && (floating || !tasks.watching)) return undefined;
      if (!tasks.watching) invalidateDomains(domains, session);
      fail(failure instanceof Error ? failure : '操作失败', batch?.details);
      if (mounted.current && failure instanceof ApiError && failure.payload) return failure.payload;
      return undefined;
    } finally {
      tasks.finish();
      if (controller.current === pending) controller.current = null;
      if (mounted.current) { setBusy(false); setNotice(''); }
    }
  };
  return { run, busy, error, notice };
}
