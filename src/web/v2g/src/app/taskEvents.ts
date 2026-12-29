import { useLayoutEffect, useRef } from 'react';
import { api } from '../../../api';
import { isCurrentAuthSession, type AuthSession } from '../../../authSession';
import { balanceRefreshWarning, commandResult, type WaitForTask } from '../../../domain/commandResult';
import { TaskUnverifiedError } from '../../../domain/taskSubscription';
import { toast, type FailedThing } from '@/components/ui/toast';
import { invalidateDomains, type DomainId } from './domainResources';

// 复用中的任务可能同时从不同页面观察。只记已经刷新的版本和领域，不缓存任务正文。
const refreshed = new WeakMap<AuthSession, Map<string, Set<DomainId>>>();

export function refreshCompletedTasks(session: AuthSession, versions: string[], domains: DomainId[]) {
  if (!versions.length || !isCurrentAuthSession(session)) return;
  const seen = refreshed.get(session) ?? new Map<string, Set<DomainId>>();
  refreshed.set(session, seen);
  const changed = new Set<DomainId>();
  for (const key of versions) {
    const previous = seen.get(key) ?? new Set<DomainId>();
    for (const domain of domains) {
      if (!previous.has(domain)) changed.add(domain);
      previous.add(domain);
    }
    seen.set(key, previous);
  }
  if (changed.size) invalidateDomains([...changed], session);
}

/** 页面只拥有读流。浮动操作离开页面时保留已提交的写入，停止观察和提示。 */
export function useTaskScope(present = true) {
  const page = useRef(new AbortController());
  useLayoutEffect(() => {
    if (present) page.current = new AbortController();
    return () => page.current.abort();
  }, [present]);

  return (session: AuthSession, operation: AbortSignal, domains: DomainId[], slot?: string) => {
    const signal = AbortSignal.any([page.current.signal, operation]);
    const versions: string[] = [];
    let watching = false;
    let verification: { message: string; details?: readonly FailedThing[] } | undefined;
    // 提交、订阅和订阅后的回执核对都可能发现结果不明。只在 finish 里提示一次。
    const requestVerification = (error: unknown, details?: readonly FailedThing[]) => {
      if (error instanceof TaskUnverifiedError) verification = { message: error.message, details };
      return !!verification;
    };
    const wait: WaitForTask = async taskId => {
      watching = true;
      let task;
      try {
        if (typeof taskId !== 'string') throw new TaskUnverifiedError();
        task = await api.watchTask(taskId, { signal });
      } catch (error) {
        requestVerification(error);
        throw error;
      }
      if (signal.aborted || !isCurrentAuthSession(session)) throw new DOMException('请求已取消', 'AbortError');
      versions.push(task.id + ':' + task.revision);
      if (task.status === 'failed') throw new Error(task.error || '后台任务失败');
      const result = commandResult(task.result ?? { message: task.message });
      // 连接初始化已有按项汇总的余额提示，避免批量导入时逐条再弹一次。
      if (task.warning && task.warning !== balanceRefreshWarning(result)) toast.info(task.warning);
      return result;
    };
    return {
      wait,
      requestVerification,
      get watching() { return watching; },
      finish() {
        if (signal.aborted || !isCurrentAuthSession(session)) {
          if (verification && slot) toast.close(slot);
          return;
        }
        refreshCompletedTasks(session, versions, domains);
        if (verification) toast.verify(verification.message, () => invalidateDomains(domains, session), slot, verification.details);
      },
    };
  };
}
