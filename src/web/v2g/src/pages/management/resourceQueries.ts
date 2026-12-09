import { formatUsd } from '../../../../domain/displayFormat';
import { useEffect, useRef, useState } from 'react';
import { toast } from '@/components/ui/toast';
import { ApiError, api, type ApiRequestOptions } from '../../../../api';
import { getAuthSession, isCurrentAuthSession } from '../../../../authSession';
import { invalidateDomains, useDomainResource, type DomainId } from '@/app/domainResources';

export { api };
export type { ManagementAccount, ManagementSite, ManagementToken, ManagementDownstreamKey } from '../../../../../shared/managementResources';

export function useSites() {
  return useDomainResource(['sites'], (signal) => api.getManagementSites({ signal }));
}

export function useAccounts() {
  return useDomainResource(['accounts'], (signal, context) => api.getManagementAccounts(context.forceRefresh, { signal }));
}

export function commandResult(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('服务器没有返回有效的操作结果');
  const result = value as Record<string, unknown>;
  if (result.success === false || result.error) {
    const partialCount = [result.refreshed, result.imported, result.createdCount].some((count) => typeof count === 'number' && count > 0);
    if (partialCount && Array.isArray(result.items)) return result;
    const warnings = commandWarnings(result);
    throw new Error(typeof result.message === 'string' ? result.message : typeof result.error === 'string' ? result.error : warnings.length > 0 ? warnings.join('；') : '操作失败');
  }
  return result;
}

export function savedResourceId(value: unknown): number {
  const result = commandResult(value);
  if (typeof result.id !== 'number' || !Number.isSafeInteger(result.id) || result.id <= 0) throw new Error('服务器未返回已保存的资源 ID');
  return result.id;
}

export function modelNames(value: unknown): string[] {
  const result = commandResult(value);
  if (!Array.isArray(result.models)) throw new Error('模型列表响应无效');
  return result.models.filter((model): model is string => typeof model === 'string');
}

export function commandWarnings(result: Record<string, unknown>): string[] {
  const lists = [result.failedItems, result.items, result.results];
  const rows = lists.flatMap((list) => Array.isArray(list) ? list : []);
  const failed = rows.flatMap((row: unknown) => {
    if (!row || typeof row !== 'object') return [];
    const item = row as Record<string, unknown>;
    if (item.status !== 'failed' && item.success !== false && !Array.isArray(result.failedItems)) return [];
    return [`#${String(item.id ?? item.accountId ?? item.index ?? '')}: ${String(item.message ?? item.error ?? '操作失败')}`];
  });
  if (result.coverageRefresh && typeof result.coverageRefresh === 'object') {
    const coverage = result.coverageRefresh as Record<string, unknown>;
    const refresh = Array.isArray(coverage.refresh) ? coverage.refresh : [];
    for (const row of refresh) {
      if (row && typeof row === 'object' && 'status' in row && row.status === 'failed') failed.push('模型覆盖刷新失败，可稍后重新发现模型');
    }
    if (coverage.rebuild && typeof coverage.rebuild === 'object' && 'success' in coverage.rebuild && coverage.rebuild.success === false) failed.push('资源已保存，路由重建失败');
  }
  if (result.taskResult && typeof result.taskResult === 'object') {
    failed.push(...commandWarnings(result.taskResult as Record<string, unknown>));
  }
  return failed;
}

function commandMessage(result: Record<string, unknown>, message: string) {
  const warnings = commandWarnings(result);
  if (warnings.length > 0) return `部分操作未完成：${warnings.join('；')}`;
  if (result.queued === true || result.jobId) return typeof result.message === 'string' ? result.message : `任务已排队（${String(result.jobId ?? '')}）`;
  if (typeof result.message === 'string') return result.message;
  return message;
}

function taskDelay(signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) { reject(new DOMException('Aborted', 'AbortError')); return; }
    const abort = () => { clearTimeout(timer); reject(new DOMException('Aborted', 'AbortError')); };
    const timer = setTimeout(() => { signal.removeEventListener('abort', abort); resolve(); }, 1500);
    signal.addEventListener('abort', abort, { once: true });
  });
}

export function useResourceAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const pending = useRef<AbortController | null>(null);
  useEffect(() => () => pending.current?.abort(), []);

  const run = async <T,>(action: (options: ApiRequestOptions) => Promise<T>, domains: DomainId[], message = '操作已完成'): Promise<T | undefined> => {
    if (pending.current) return undefined;
    const controller = new AbortController();
    const session = getAuthSession();
    pending.current = controller;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const result = await action({ signal: AbortSignal.any([controller.signal, session.signal]) });
      if (controller.signal.aborted || !isCurrentAuthSession(session)) return undefined;
      const record = commandResult(result);
      invalidateDomains(domains, session);
      setNotice(commandMessage(record, message));
      const waitForTask = async (jobId: string): Promise<Record<string, unknown>> => {
        const signal = AbortSignal.any([controller.signal, session.signal]);
        const readTask = async (): Promise<Record<string, unknown>> => {
          const taskResponse = commandResult(await api.getTask(jobId, { signal }));
          const task = commandResult(taskResponse.task);
          if (task.status === 'failed') throw new Error(typeof task.error === 'string' ? task.error : '后台任务失败');
          if (task.status === 'succeeded') {
            return commandResult(task.result ?? { message: task.message });
          }
          await taskDelay(signal);
          return readTask();
        };
        return readTask();
      };
      const taskResult = typeof record.jobId === 'string' ? await waitForTask(record.jobId) : null;
      if (controller.signal.aborted || !isCurrentAuthSession(session)) return undefined;
      if (taskResult) invalidateDomains(domains, session);
      const completed = taskResult ?? record;
      const completedMessage = commandMessage(completed, message);
      setNotice(completedMessage);
      const partial = commandWarnings(completed).length > 0;
      if (partial) { setError(completedMessage); toast.error(completedMessage); }
      if (!partial) toast.success(completedMessage);
      return taskResult ? { ...result, taskResult } : result;
    } catch (failure) {
      if (failure instanceof ApiError && failure.payload && typeof failure.payload === 'object' && 'committed' in failure.payload && failure.payload.committed === true) invalidateDomains(domains, session);
      if (!controller.signal.aborted && isCurrentAuthSession(session)) setError(failure instanceof Error ? failure.message : '操作失败');
      return undefined;
    } finally {
      pending.current = null;
      if (!controller.signal.aborted && isCurrentAuthSession(session)) setBusy(false);
    }
  };
  return { run, busy, error, notice };
}

export function useTokens(accountId?: number) {
  return useDomainResource(['tokens', 'accounts'], (signal) => api.getManagementAccountTokens(accountId, { signal }), { resourceKey: accountId ?? 'all' });
}

export function useDownstreamKeys() {
  return useDomainResource(['downstreamKeys'], async (signal) => {
    const result = await api.getManagementDownstreamKeys({ signal });
    commandResult(result);
    return result.items;
  });
}

export function formatMoney(value: number | null): string {
  if (value === null) return '未测量';
  return formatUsd(value);
}
