import type { KeyBatchResult } from '../../../../../shared/keyAdminContracts';
import { keyFailures, withBatchStop } from './keyActions';
import { readAccounts, readSiteAccounts } from '../../../../api';
import { useIsPresent } from 'motion/react';
import { useCallback, useLayoutEffect, useId, useRef, useState } from 'react';
import { toast } from '@/components/ui/toast';
import { ApiError, api, type ApiRequestOptions } from '../../../../api';
import { getAuthSession, isCurrentAuthSession } from '../../../../authSession';
import { isAbortError } from '../../../../components/useAsyncResource';
import { toPositiveInteger } from '../../../../numberFormat';
import { asTrimmedString, isRecord, recordsOf } from '../../../../valueHelpers';
import { commandFailures, commandResult, commandWarnings, coverageRows, waitForCommandTasks, type WaitForTask } from '../../../../domain/commandResult';
import { invalidateDomains, useDomainResource, type DomainId } from '@/app/domainResources';
import { useTaskScope } from '@/app/taskEvents';
import { inTurn } from '@/components/shared/inTurn';
import type { FailedItem } from '@/components/shared/useSwitches';
import type { ManagementAccount } from '../../../../../shared/managementResources';

export { api, commandFailures, commandResult, commandWarnings };
export type { ManagementAccount, ManagementSite, ManagementToken, ManagementDownstreamKey } from '../../../../../shared/managementResources';

export function useSites(enabled = true) {
  return useDomainResource(['sites'], (signal) => api.listSites({ signal }), { enabled });
}

export function useSiteAccounts() {
  return useDomainResource(['accounts'], (signal, context) => readSiteAccounts(context.forceRefresh, { signal }));
}

export function useAccounts(pollIntervalMs?: number) {
  return useDomainResource(['accounts'], (signal, context) => readAccounts(context.forceRefresh, { signal }), { pollIntervalMs });
}

/** 只有登录类连接在站点上有令牌，API Key 和 OAuth 连接没有。 */
export function hasSiteTokens(account: Pick<ManagementAccount, 'credentialMode' | 'oauthProvider'>): boolean {
  return account.credentialMode !== 'apikey' && !account.oauthProvider;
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
  const saved = commandResult(await api.sites.replaceDisabledModels(siteId, [...models], options, scope));
  try {
    commandResult(await api.routes.rebuild(options));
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
  const current = modelNames(await api.sites.disabledModels(siteId, options));
  const rest = current.filter((name) => !models.includes(name));
  return saveSiteDisabledModels(siteId, disabled ? [...rest, ...models] : rest, options, scope);
}

export const BATCH_LIMIT = 500;

/** 传入本批 ID 时只认明确的成功回执，失败优先。只读取失败明细的调用方可省略 ID。 */
function failureReasons(result: Record<string, unknown>, ids?: readonly number[]) {
  const reasons = new Map<number, string>();
  for (const { id, message } of recordsOf(result.failedItems)) {
    if (typeof id === 'number') reasons.set(id, asTrimmedString(message) || '操作失败');
  }
  if (!ids) return reasons;
  const confirmed = new Set(Array.isArray(result.successIds) ? result.successIds : []);
  const missed = new Map<number, string>();
  for (const id of ids) {
    const reason = reasons.get(id);
    if (reason || !confirmed.has(id)) missed.set(id, reason ?? '服务端未确认完成');
  }
  return missed;
}

export function failedItemsOf(result: Record<string, unknown>, ids?: readonly number[]): FailedItem[] {
  return Array.from(failureReasons(result, ids), ([id, message]) => ({ id, message }));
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

/** 重新检测一个连接。只有 API Key 的连接没有会话可查，服务器会直接跳过，改成重新读取模型。 */
export const checkConnection = (
  { id, identityRevision, capabilities }: Pick<ManagementAccount, 'id' | 'identityRevision' | 'capabilities'>,
  options: ApiRequestOptions,
): Promise<unknown> =>
  capabilities.proxyOnly
    ? discoverModels(id, identityRevision, options)
    : api.refreshAccountHealth({ accountId: id, wait: true }, options);

/** 传空字符串时不提示，用于只读取数据的操作。 */
type CompletedMessage = string | ((completed: Record<string, unknown>) => string);

/** 说明做到哪一步，例如“正在检测 12/45”。能中途停下的传入 stop。 */
export type Say = (progress: string, stop?: () => void) => void;

function completedMessage(result: Record<string, unknown>, message: CompletedMessage) {
  if (typeof result.message === 'string') return result.message;
  return typeof message === 'string' ? message : message(result);
}

function isCommittedFailure(error: unknown) {
  return error instanceof ApiError && isRecord(error.payload) && error.payload.committed === true;
}

/**
 * 成功用浮动提示，失败原因留在 `error` 由页面显示；`notice` 只在等待后台任务时有值。
 * 列表页传 floating：进度、结果和原因都用同一条浮动提示，列表不会被推下去，离开页面也会做完。
 */
export function useResourceAction({ floating = false } = {}) {
  const slot = useId();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const pending = useRef<AbortController | null>(null);
  const mounted = useRef(false);
  // 抽屉开始退场就停止等待，不让迟到的任务在动画期间再次刷新列表。
  const present = useIsPresent();
  const observe = useTaskScope(present);
  useLayoutEffect(() => {
    mounted.current = present;
    return () => {
      mounted.current = false;
      if (!floating) pending.current?.abort();
    };
  }, [floating, present]);

  const run = async <T,>(
    action: (options: ApiRequestOptions, say: Say, wait: WaitForTask) => Promise<T>,
    domains: DomainId[],
    message: CompletedMessage = '操作已完成',
    /** 单条操作只有一个失败原因时直接说明，批量操作仍逐条列出名称。 */
    { single = false } = {},
  ): Promise<T | undefined> => {
    if (pending.current) return undefined;
    const controller = new AbortController();
    const session = getAuthSession();
    pending.current = controller;
    let working = false;
    const say: Say = (progress, stop) => {
      if (controller.signal.aborted || !isCurrentAuthSession(session)) return;
      working = true;
      if (floating) toast.working(progress, { id: slot, stop });
      else setNotice(progress);
    };
    setBusy(true);
    setError('');
    setNotice('');
    if (floating) toast.closeFailed(slot);
    const signal = AbortSignal.any([controller.signal, session.signal]);
    const tasks = observe(session, signal, domains, floating ? slot : undefined);
    try {
      const result = await action({ signal }, say, tasks.wait);
      if (controller.signal.aborted || !isCurrentAuthSession(session)) return undefined;
      const record = commandResult(result);
      const jobs = waitForCommandTasks(record, tasks.wait, signal);
      // 新连接已经保存，初始化是第二个结果。仅仅排队的命令等终态后再刷新。
      if (!tasks.watching || record.batch || record.id != null || record.accountId != null) invalidateDomains(domains, session);
      if (jobs) say(record.batch ? '连接已保存，正在初始化，可以先关闭'
        : typeof record.message === 'string' ? record.message : '任务已开始，正在等待结果…');
      const completion = jobs ? await jobs : null;
      if (controller.signal.aborted || !isCurrentAuthSession(session)) return undefined;
      const taskResult = completion?.taskResult;
      const completed = taskResult ?? record;
      const failures = commandFailures(completed);
      if (completion?.batchWarning) toast.info(completion.batchWarning);
      const success = failures.length > 0 || completion?.batchWarning ? '' : completedMessage(completed, message);
      if (failures.length > 0) {
        if (floating && single && failures.length === 1) toast.failed(failures[0]!.error, undefined, { id: slot });
        else if (floating) toast.failed('部分操作未完成', failures, { id: slot });
        else setError(`部分操作未完成：${commandWarnings(completed).join('；')}`);
      } else if (success) toast.success(success, floating ? { id: slot } : undefined);
      else if (floating && working) toast.close(slot);
      // 已经离开页面，结果说明过就够了，不再接着做页面上的事。
      if (!mounted.current) return undefined;
      return taskResult ? { ...result, taskResult } : result;
    } catch (failure) {
      if (isCommittedFailure(failure) || (failure instanceof ApiError && isRecord(failure.payload)
        && failure.payload.reason === 'unconfirmed')) invalidateDomains(domains, session);
      if (controller.signal.aborted || !isCurrentAuthSession(session)) return undefined;
      if (isAbortError(failure)) {
        if (floating && working) toast.close(slot);
        return undefined;
      }
      if (floating && tasks.requestVerification(failure)) return undefined;
      // 批量操作全部失败时，只有总数没法定位问题，把每一项的原因一起列出来。
      const details = failure instanceof ApiError && isRecord(failure.payload) ? failure.payload : {};
      if (floating) toast.failed(failure instanceof Error ? failure : '操作失败', commandFailures(details), { id: slot });
      else setError([failure instanceof Error ? failure.message : '操作失败', ...commandWarnings(details)].join('；'));
      return undefined;
    } finally {
      tasks.finish();
      pending.current = null;
      // 会话切换后丢弃结果，但仍需结束当前操作的等待状态。
      if (floating && working && signal.aborted) toast.close(slot);
      if (!controller.signal.aborted) { setBusy(false); setNotice(''); }
    }
  };
  const clearError = useCallback(() => setError(''), []);
  return { run, busy, error, notice, clearError };
}

/** 对选中的几条一起做一件事。没做成的继续选着，写明是哪一条、为什么，并返回它们。 */
export async function runPicked<T extends { id: number }>(
  { run }: Pick<ReturnType<typeof useResourceAction>, 'run'>,
  picked: readonly T[],
  {
    nameOf,
    request,
    atOnce,
    keyBatch,
    domains,
    message,
    drop,
  }: {
    nameOf: (row: T) => string;
    /** 接口限额更小时可以调低。 */
    atOnce?: number;
    domains: DomainId[];
    message: string;
    /** 从选择里去掉做成了的。 */
    drop: (ids: readonly string[]) => void;
  } & (
    | { keyBatch: true; request: (ids: number[], options: ApiRequestOptions) => Promise<KeyBatchResult> }
    | { keyBatch?: false; request: (ids: number[], options: ApiRequestOptions) => Promise<unknown> }
  ),
): Promise<T[] | undefined> {
  const session = getAuthSession();
  const size = Math.min(toPositiveInteger(atOnce) ?? BATCH_LIMIT, BATCH_LIMIT);
  const submit = (stop?: AbortSignal) => run(
    (options) =>
      inTurn(async () => {
        const done = new Set<number>();
        const failedItems: { name: string; message: string }[] = [];
        const checkCancelled = (error?: unknown) => {
          const current = isCurrentAuthSession(session);
          if (current && !options.signal?.aborted) return;
          // 取消时 run 不会收到 done。带 committed 的错误仍由 run 统一刷新。
          if (current && done.size > 0 && !isCommittedFailure(error)) invalidateDomains(domains, session);
          throw error ?? new DOMException('请求已取消', 'AbortError');
        };
        checkCancelled();
        for (let from = 0; from < picked.length; from += size) {
          if (stop?.aborted) {
            for (const row of picked.slice(from)) failedItems.push({ name: nameOf(row), message: '已取消，尚未提交' });
            break;
          }
          const part = picked.slice(from, from + size);
          const ids = part.map(({ id }) => id);
          let reasons: Map<number, string>;
          try {
            reasons = keyBatch
              ? new Map(keyFailures(await request(ids, options)).map(item => [item.id, item.message]))
              : failureReasons(commandResult(await request(ids, options)), ids);
          } catch (error) {
            if (from === 0) throw error;
            checkCancelled(error);
            // 已经收到前面几批的回执。停止发送，保留这批和还没提交的记录。
            const reason = error instanceof Error && error.message ? error.message : '操作失败';
            for (const row of part) failedItems.push({ name: nameOf(row), message: reason });
            for (const row of picked.slice(from + size)) failedItems.push({ name: nameOf(row), message: '前一批操作中断，尚未提交' });
            break;
          }
          for (const row of part) {
            const reason = reasons.get(row.id);
            if (reason) failedItems.push({ name: nameOf(row), message: reason });
            else done.add(row.id);
          }
          checkCancelled();
        }
        return { success: true, done, failedItems };
      }),
    domains,
    message,
  );
  const result = keyBatch ? await withBatchStop(picked.length, size, submit) : await submit();
  if (!result || !isCurrentAuthSession(session)) return undefined;
  drop([...result.done].map(String));
  return picked.filter(({ id }) => !result.done.has(id));
}

export function useTokens(accountId?: number) {
  return useDomainResource(['tokens', 'accounts'], (signal) => api.accountTokens.list(accountId, { signal }), { resourceKey: accountId ?? 'all' });
}

/** 完整的密钥不放在列表里，用到时才读。 */
export async function readKeyValue(id: number, options?: ApiRequestOptions): Promise<string> {
  return api.downstreamKeys.readSecret(id, options);
}

export function useDownstreamKeys() {
  return useDomainResource(['downstreamKeys'], (signal) => api.downstreamKeys.list({ signal }));
}
