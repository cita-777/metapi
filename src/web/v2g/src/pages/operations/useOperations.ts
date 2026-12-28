import { useEffect, useId, useRef, useState } from 'react';
import { api, ApiError, type ApiRequestOptions } from '../../../../api';
import { getAuthSession, isCurrentAuthSession } from '../../../../authSession';
import { isAbortError } from '../../../../components/useAsyncResource';
import { toast, type FailedThing } from '@/components/ui/toast';
import { useDomainResource, invalidateDomains, type DomainId } from '@/app/domainResources';
import { commandFailures } from '../management/resourceQueries';
import type { RecordQuery } from '../../../../domain/operationsContracts';

export { api };
export const operationsDomains: DomainId[] = ['settings', 'sites', 'accounts', 'tokens', 'routes', 'models', 'downstreamKeys', 'oauth', 'checkin', 'events', 'announcements', 'usage'];
export function useRuntimeSettings() { return useDomainResource(['settings'], (signal) => api.getOperationsSettings({ signal })); }
export function useCheckinLogs(query: RecordQuery) { return useDomainResource(['checkin'], (signal) => api.getCheckinQuery(query, { signal }), { resourceKey: JSON.stringify(query) }); }
export function useEvents(query: RecordQuery) { return useDomainResource(['events'], (signal) => api.getEventsQuery(query, { signal }), { resourceKey: JSON.stringify(query) }); }
export function useAnnouncements(query: RecordQuery) { return useDomainResource(['announcements'], (signal) => api.getAnnouncementsQuery(query, { signal }), { resourceKey: JSON.stringify(query) }); }

/** 点开就算读过。离开页面也会继续完成；失败时保持未读，不打断阅读。 */
export async function markRead(kind: 'events' | 'announcements', id: number) {
  const session = getAuthSession();
  const options = { signal: session.signal };
  try {
    await (kind === 'events' ? api.markEventsRead([id], options) : api.markAnnouncementsRead([id], options));
    if (isCurrentAuthSession(session)) invalidateDomains([kind], session);
  } catch { /* 仍显示为未读，下次点开时再标。 */ }
}
export function useBackup() { return useDomainResource(['settings'], (signal) => api.getOperationsWebdav({ signal })); }

function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('服务器操作结果无效');
  return value as Record<string, unknown>;
}
function wait(signal?: AbortSignal | null) {
  return new Promise<void>((resolve, reject) => {
    const cancel = () => { clearTimeout(timer); reject(new DOMException('已取消', 'AbortError')); };
    const timer = setTimeout(() => { signal?.removeEventListener('abort', cancel); resolve(); }, 1200);
    if (signal?.aborted) { cancel(); return; }
    signal?.addEventListener('abort', cancel, { once: true });
  });
}

/** 等后台任务做完，返回它的结果。页面隐藏时先不问。每次还没做完时调用 onProgress。 */
export async function awaitTask(taskId: string, options: ApiRequestOptions, onProgress?: () => void): Promise<Record<string, unknown>> {
  for (;;) {
    if (document.visibilityState !== 'hidden') {
      const task = record(record(await api.getTask(taskId, options)).task);
      if (task.status === 'failed') throw new Error(typeof task.error === 'string' ? task.error : '后台任务失败');
      if (task.status === 'succeeded') return task.result && typeof task.result === 'object' ? record(task.result) : {};
      onProgress?.();
    }
    await wait(options.signal);
  }
}

/**
 * 成功用浮动提示，失败原因留在 `error` 由页面显示；`notice` 只在等待后台任务时有值。
 * 列表页传 floating：进度、结果和原因都用同一条浮动提示，列表不会被推下去，离开页面也会做完。
 */
export function useOperationsAction({ floating = false } = {}) {
  const slot = useId();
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
  const run = async (operation: (options: ApiRequestOptions, say: (progress: string) => void) => Promise<unknown>, domains: DomainId[] = ['settings'], label?: string): Promise<unknown> => {
    if (controller.current) return undefined;
    const pending = new AbortController();
    controller.current = pending;
    const session = getAuthSession();
    const signal = AbortSignal.any([pending.signal, session.signal]);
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
      const response = await operation({ signal }, say);
      if (!current()) return undefined;
      const result = record(response);
      invalidateDomains(domains, session);
      const taskId = result.jobId ?? result.taskId;
      if (typeof taskId === 'string') {
        say(typeof result.message === 'string' ? result.message : '任务已开始，正在等待结果…');
        const detail = await awaitTask(taskId, { signal });
        if (!current()) return undefined;
        invalidateDomains(domains, session);
        const summary = detail.summary && typeof detail.summary === 'object' ? record(detail.summary) : detail;
        if (typeof summary.failed === 'number' && summary.failed > 0) fail(`任务完成，失败 ${summary.failed} 项，请查看记录与逐项原因`);
        else succeed();
        return mounted.current ? response : undefined;
      }
      const message = typeof result.message === 'string' ? result.message : undefined;
      if (Array.isArray(result.failedItems) && result.failedItems.length > 0) fail(message ?? `部分操作失败：${result.failedItems.length} 项`, commandFailures(result));
      else if (result.success === false) fail(message ?? '部分操作未完成，请查看结果');
      else succeed(message);
      // 已经离开页面，结果说明过就够了，不再接着做页面上的事。
      return mounted.current ? response : undefined;
    } catch (failure) {
      if (!current()) return undefined;
      if (isAbortError(failure)) {
        if (floating && working) toast.close(slot);
        return undefined;
      }
      invalidateDomains(domains, session);
      fail(failure instanceof Error ? failure : '操作失败');
      if (mounted.current && failure instanceof ApiError && failure.payload) return failure.payload;
      return undefined;
    } finally {
      if (controller.current === pending) controller.current = null;
      if (current()) { setBusy(false); setNotice(''); }
    }
  };
  return { run, busy, error, notice };
}
