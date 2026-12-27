import { modelKeyRebuildWarning } from '../../shared/siteConnectionModes.js';
import { isRecord } from '../valueHelpers.js';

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

export function coverageRows(result: Record<string, unknown>): Record<string, unknown>[] {
  if (!isRecord(result.coverageRefresh) || !Array.isArray(result.coverageRefresh.refresh)) return [];
  return result.coverageRefresh.refresh.filter(isRecord);
}

export function balanceRefreshWarning(result: Record<string, unknown>): string | undefined {
  const balance = isRecord(result.coverageRefresh) ? result.coverageRefresh.balance : null;
  return isRecord(balance) && balance.success === false && typeof balance.error === 'string' ? balance.error : undefined;
}

export function commandWarnings(result: Record<string, unknown>, options?: { excludeBalance: boolean }): string[] {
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
  const rebuild = isRecord(result.coverageRefresh) ? result.coverageRefresh.rebuild : null;
  if (isRecord(rebuild) && rebuild.success === false) {
    // 其他重建回执的 error 可能包含内部异常，只展示已知的保存提示。
    failed.push(rebuild.error === modelKeyRebuildWarning ? modelKeyRebuildWarning : '资源已保存，路由重建失败');
  }
  const balance = balanceRefreshWarning(result);
  if (balance && !options?.excludeBalance) failed.push(balance);
  if (result.taskResult && typeof result.taskResult === 'object') {
    failed.push(...commandWarnings(result.taskResult as Record<string, unknown>, options));
  }
  return failed;
}

function taskDelay(signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) { reject(new DOMException('请求已取消', 'AbortError')); return; }
    const abort = () => { clearTimeout(timer); reject(new DOMException('请求已取消', 'AbortError')); };
    const timer = setTimeout(() => { signal.removeEventListener('abort', abort); resolve(); }, 1500);
    signal.addEventListener('abort', abort, { once: true });
  });
}

export async function waitForTask(read: () => Promise<unknown>, signal: AbortSignal): Promise<Record<string, unknown>> {
  while (!signal.aborted) {
    const task = commandResult(commandResult(await read()).task);
    if (task.status === 'failed') throw new Error(typeof task.error === 'string' ? task.error : '后台任务失败');
    if (task.status === 'succeeded') return commandResult(task.result ?? { message: task.message });
    await taskDelay(signal);
  }
  throw new DOMException('请求已取消', 'AbortError');
}
