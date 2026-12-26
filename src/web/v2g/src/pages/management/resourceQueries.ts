import { useCallback, useEffect, useRef, useState } from 'react';
import { toast } from '@/components/ui/toast';
import { ApiError, api, type ApiRequestOptions } from '../../../../api';
import { getAuthSession, isCurrentAuthSession } from '../../../../authSession';
import { isAbortError } from '../../../../components/useAsyncResource';
import { isRecord } from '../../../../valueHelpers';
import { invalidateDomains, useDomainResource, type DomainId } from '@/app/domainResources';
import type { ManagementAccount } from '../../../../../shared/managementResources';

export { api };
export type { ManagementAccount, ManagementSite, ManagementToken, ManagementDownstreamKey } from '../../../../../shared/managementResources';

export function useSites(enabled = true) {
  return useDomainResource(['sites'], (signal) => api.getManagementSites({ signal }), { enabled });
}

export function useAccounts(enabled = true) {
  return useDomainResource(['accounts'], (signal, context) => api.getManagementAccounts(context.forceRefresh, { signal }), { enabled });
}

/** 只有登录类连接在站点上有令牌，API Key 和 OAuth 连接没有。 */
export function hasSiteTokens(account: Pick<ManagementAccount, 'credentialMode' | 'oauthProvider'>): boolean {
  return account.credentialMode !== 'apikey' && !account.oauthProvider;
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

/** 保存站点的禁用模型。名单只影响之后生成的通道，要重新生成一次路由才会生效。 */
export async function saveSiteDisabledModels(
  siteId: number,
  models: readonly string[],
  options: ApiRequestOptions,
  scope?: 'ordinary',
): Promise<Record<string, unknown>> {
  const saved = commandResult(await api.updateSiteDisabledModels(siteId, [...models], options, scope));
  try {
    commandResult(await api.rebuildRoutes(false, true, options));
  } catch (error) {
    if (options.signal?.aborted) throw error;
    const reason = error instanceof Error ? `：${error.message}` : '';
    // 名单已经保存，标明 committed，页面才会重新读取。
    throw new ApiError(500, `禁用的模型已保存，但路由没有重新生成${reason}`, { committed: true });
  }
  return saved;
}

/** 在站点上禁用或恢复几个模型。服务器只接受完整列表，先读出现有的再改。 */
export async function setSiteModelsDisabled(
  siteId: number,
  models: readonly string[],
  disabled: boolean,
  options: ApiRequestOptions,
  scope?: 'ordinary',
): Promise<unknown> {
  const current = modelNames(await api.getSiteDisabledModels(siteId, options));
  const rest = current.filter((name) => !models.includes(name));
  return saveSiteDisabledModels(siteId, disabled ? [...rest, ...models] : rest, options, scope);
}

function coverageRows(result: Record<string, unknown>): Record<string, unknown>[] {
  if (!isRecord(result.coverageRefresh) || !Array.isArray(result.coverageRefresh.refresh)) return [];
  return result.coverageRefresh.refresh.filter(isRecord);
}

export function commandWarnings(result: Record<string, unknown>): string[] {
  const lists = [result.failedItems, result.items, result.results];
  const rows = lists.flatMap((list) => Array.isArray(list) ? list : []);
  const failed = rows.flatMap((row: unknown) => {
    if (!row || typeof row !== 'object') return [];
    const item = row as Record<string, unknown>;
    if (item.status !== 'failed' && item.success !== false && !Array.isArray(result.failedItems)) return [];
    const id = item.id ?? item.accountId;
    // 批量添加 API Key 失败时没有连接 ID，按用户填写的行号从 1 起指出是哪一个。
    const label = id != null ? `#${String(id)}` : typeof item.index === 'number' ? `Key #${item.index + 1}` : String(item.name ?? '#');
    return [`${label}: ${String(item.message ?? item.error ?? '操作失败')}`];
  });
  const coverage = coverageRows(result);
  for (const row of coverage) {
    if (row.status !== 'failed') continue;
    const reason = typeof row.errorMessage === 'string' && row.errorMessage ? row.errorMessage : '模型覆盖刷新失败，可稍后重新发现模型';
    failed.push(coverage.length > 1 ? `#${String(row.accountId)}: ${reason}` : reason);
  }
  if (isRecord(result.coverageRefresh) && isRecord(result.coverageRefresh.rebuild) && result.coverageRefresh.rebuild.success === false) failed.push('资源已保存，路由重建失败');
  if (result.taskResult && typeof result.taskResult === 'object') {
    failed.push(...commandWarnings(result.taskResult as Record<string, unknown>));
  }
  return failed;
}

/** 本次操作读到的模型数；没有触发模型发现时为 undefined。 */
export function discoveredModelCount(result: Record<string, unknown>): number | undefined {
  if (isRecord(result.taskResult)) return discoveredModelCount(result.taskResult);
  const discovered = coverageRows(result).filter((row) => row.status === 'success');
  return discovered.length > 0 ? discovered.reduce((sum, row) => sum + Number(row.modelCount ?? 0), 0) : undefined;
}

/** 启用连接后立即读取模型。连接本身已保存，读取失败只作为提醒返回。 */
export async function discoverModels(id: number, identityRevision: number, options: ApiRequestOptions) {
  const receipt = (row: unknown) => ({ success: true, coverageRefresh: { refresh: [row], rebuild: null } });
  const failed = (errorMessage: unknown) => receipt({ accountId: id, status: 'failed', errorMessage });
  try {
    const response: unknown = await api.refreshAccountCoverage(id, identityRevision, options);
    if (!isRecord(response)) return failed('');
    return response.success === false ? failed(response.message) : receipt(response.result);
  } catch (error) {
    if (options.signal?.aborted) throw error;
    return failed(error instanceof Error ? error.message : '');
  }
}

/** 停用时创建的连接没有读取过模型，启用后不补这一步就不能参与路由。 */
export async function discoverMissingModels(accounts: readonly ManagementAccount[], options: ApiRequestOptions) {
  const refresh: unknown[] = [];
  for (const account of accounts) {
    if (account.modelCount > 0) continue;
    const receipt = await discoverModels(account.id, account.identityRevision, options);
    refresh.push(...receipt.coverageRefresh.refresh);
  }
  return refresh.length > 0 ? { coverageRefresh: { refresh, rebuild: null } } : {};
}

/** 传空字符串时不提示，用于只读取数据的操作。 */
type CompletedMessage = string | ((completed: Record<string, unknown>) => string);

function completedMessage(result: Record<string, unknown>, message: CompletedMessage) {
  if (typeof result.message === 'string') return result.message;
  return typeof message === 'string' ? message : message(result);
}

function taskDelay(signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) { reject(new DOMException('请求已取消', 'AbortError')); return; }
    const abort = () => { clearTimeout(timer); reject(new DOMException('请求已取消', 'AbortError')); };
    const timer = setTimeout(() => { signal.removeEventListener('abort', abort); resolve(); }, 1500);
    signal.addEventListener('abort', abort, { once: true });
  });
}

/** 成功用浮动提示，失败原因留在 `error` 由页面显示；`notice` 只在等待后台任务时有值。 */
export function useResourceAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const pending = useRef<AbortController | null>(null);
  useEffect(() => () => pending.current?.abort(), []);

  const run = async <T,>(action: (options: ApiRequestOptions) => Promise<T>, domains: DomainId[], message: CompletedMessage = '操作已完成'): Promise<T | undefined> => {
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
      if (typeof record.jobId === 'string') setNotice(typeof record.message === 'string' ? record.message : '任务已开始，正在等待结果…');
      const taskResult = typeof record.jobId === 'string' ? await waitForTask(record.jobId) : null;
      if (controller.signal.aborted || !isCurrentAuthSession(session)) return undefined;
      if (taskResult) invalidateDomains(domains, session);
      const completed = taskResult ?? record;
      const warnings = commandWarnings(completed);
      const success = warnings.length > 0 ? '' : completedMessage(completed, message);
      if (warnings.length > 0) setError(`部分操作未完成：${warnings.join('；')}`);
      if (success) toast.success(success);
      return taskResult ? { ...result, taskResult } : result;
    } catch (failure) {
      if (failure instanceof ApiError && failure.payload && typeof failure.payload === 'object' && 'committed' in failure.payload && failure.payload.committed === true) invalidateDomains(domains, session);
      // 批量操作全部失败时，只有总数没法定位问题，把每一项的原因一起列出来。
      const details = failure instanceof ApiError && isRecord(failure.payload) ? commandWarnings(failure.payload) : [];
      if (!controller.signal.aborted && isCurrentAuthSession(session) && !isAbortError(failure)) setError([failure instanceof Error ? failure.message : '操作失败', ...details].join('；'));
      return undefined;
    } finally {
      pending.current = null;
      if (!controller.signal.aborted && isCurrentAuthSession(session)) { setBusy(false); setNotice(''); }
    }
  };
  const clearError = useCallback(() => setError(''), []);
  return { run, busy, error, notice, clearError };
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
