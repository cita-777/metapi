import { useEffect, useRef, useState } from 'react';
import { api, ApiError, type ApiRequestOptions } from '../../../../api';
import { getAuthSession, isCurrentAuthSession } from '../../../../authSession';
import { useDomainResource, invalidateDomains, type DomainId } from '@/app/domainResources';
import type { RecordQuery } from '../../../../domain/operationsContracts';

export { api };
export const operationsDomains: DomainId[] = ['settings', 'sites', 'accounts', 'tokens', 'routes', 'models', 'downstreamKeys', 'oauth', 'checkin', 'events', 'announcements', 'usage'];
export function useRuntimeSettings() { return useDomainResource(['settings'], (signal) => api.getOperationsSettings({ signal })); }
export function useCheckinLogs(query: RecordQuery) { return useDomainResource(['checkin'], (signal) => api.getCheckinQuery(query, { signal }), { resourceKey: JSON.stringify(query) }); }
export function useEvents(query: RecordQuery) { return useDomainResource(['events'], (signal) => api.getEventsQuery(query, { signal }), { resourceKey: JSON.stringify(query) }); }
export function useAnnouncements(query: RecordQuery) { return useDomainResource(['announcements'], (signal) => api.getAnnouncementsQuery(query, { signal }), { resourceKey: JSON.stringify(query) }); }
export function useBackup() { return useDomainResource(['settings'], (signal) => api.getOperationsWebdav({ signal })); }

function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('服务器操作结果无效');
  return value as Record<string, unknown>;
}
function wait(signal: AbortSignal) {
  return new Promise<void>((resolve, reject) => {
    const cancel = () => { clearTimeout(timer); reject(new DOMException('已取消', 'AbortError')); };
    const timer = setTimeout(() => { signal.removeEventListener('abort', cancel); resolve(); }, 1200);
    if (signal.aborted) { cancel(); return; }
    signal.addEventListener('abort', cancel, { once: true });
  });
}

export function useOperationsAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => controller.current?.abort(), []);
  const run = async (operation: (options: ApiRequestOptions) => Promise<unknown>, domains: DomainId[] = ['settings'], label = '操作已完成'): Promise<unknown> => {
    if (controller.current) return undefined;
    const pending = new AbortController();
    controller.current = pending;
    const session = getAuthSession();
    const signal = AbortSignal.any([pending.signal, session.signal]);
    const current = () => !signal.aborted && isCurrentAuthSession(session);
    setBusy(true); setError(''); setNotice('');
    try {
      const response = await operation({ signal });
      if (!current()) return undefined;
      const result = record(response);
      invalidateDomains(domains, session);
      const taskId = result.jobId ?? result.taskId;
      if (typeof taskId === 'string') {
        setNotice(typeof result.message === 'string' ? result.message : '任务已受理，正在等待执行结果…');
        while (current()) {
          if (document.visibilityState === 'hidden') { await wait(signal); continue; }
          const task = record(record(await api.getTask(taskId, { signal })).task);
          if (!current()) return undefined;
          if (task.status === 'failed') throw new Error(typeof task.error === 'string' ? task.error : '后台任务失败');
          if (task.status === 'succeeded') {
            invalidateDomains(domains, session);
            const detail = task.result && typeof task.result === 'object' ? record(task.result) : {};
            const summary = detail.summary && typeof detail.summary === 'object' ? record(detail.summary) : detail;
            const message = typeof summary.failed === 'number' && summary.failed > 0 ? `任务完成，失败 ${summary.failed} 项，请查看记录与逐项原因` : label;
            if (typeof summary.failed === 'number' && summary.failed > 0) setError(message);
            setNotice(message);
            return response;
          }
          await wait(signal);
        }
      }
      if (result.success === false) { setError(typeof result.message === 'string' ? result.message : '部分操作未完成，请查看结果'); return response; }
      if (Array.isArray(result.failedItems) && result.failedItems.length > 0) setError(`部分操作失败：${result.failedItems.length} 项`);
      setNotice(typeof result.message === 'string' ? result.message : label);
      return response;
    } catch (failure) {
      if (!current()) return undefined;
      invalidateDomains(domains, session);
      setError(failure instanceof Error ? failure.message : '操作失败');
      if (failure instanceof ApiError && failure.payload) return failure.payload;
      return undefined;
    } finally {
      if (controller.current === pending) controller.current = null;
      if (current()) setBusy(false);
    }
  };
  return { run, busy, error, notice };
}
