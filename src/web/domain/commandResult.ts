import { modelKeyRebuildWarning } from '../../shared/siteConnectionModes.js';
import { mapWithConcurrency } from '../../server/shared/async.js';
import { asTrimmedString, isRecord } from '../valueHelpers.js';
import { formatMessage, tr } from '../i18n.js';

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

type Failure = { name?: string; error: string };

export function commandWarnings(result: Record<string, unknown>, options?: { excludeBalance: boolean }): string[] {
  return commandFailures(result, options).map(({ name, error }) => name === undefined ? error : `${name}: ${error}`);
}

/** 同一份失败明细供浮动提示逐条列出，也供旧页面合并成文字。 */
export function commandFailures(result: Record<string, unknown>, options?: { excludeBalance: boolean }): Failure[] {
  const lists = [result.failedItems, result.items, result.results];
  const rows = lists.flatMap((list) => Array.isArray(list) ? list : []);
  const failed = rows.flatMap<Failure>((row: unknown) => {
    if (!row || typeof row !== 'object') return [];
    const item = row as Record<string, unknown>;
    // 健康检查期间连接变更需要重试，禁用或不支持检测的连接仍按预期跳过。
    if (item.status === 'skipped' && item.reason === 'identity_changed' && typeof item.message === 'string') {
      return [{ error: item.message }];
    }
    if (item.status !== 'failed' && item.success !== false && !Array.isArray(result.failedItems)) return [];
    const id = item.id ?? item.accountId;
    // 批量添加 API Key 失败时没有连接 ID，按用户填写的行号从 1 起指出是哪一个。
    const name = id != null ? `#${String(id)}` : typeof item.index === 'number' ? `Key #${item.index + 1}` : String(item.name ?? '#');
    return [{ name, error: String(item.message ?? item.error ?? '操作失败') }];
  });
  const coverage = coverageRows(result);
  for (const row of coverage) {
    if (row.status !== 'failed') continue;
    const reason = typeof row.errorMessage === 'string' && row.errorMessage ? row.errorMessage : '模型覆盖刷新失败，可稍后重新发现模型';
    failed.push(coverage.length > 1 ? { name: `#${String(row.accountId)}`, error: reason } : { error: reason });
  }
  const rebuild = isRecord(result.coverageRefresh) ? result.coverageRefresh.rebuild : null;
  if (isRecord(rebuild) && rebuild.success === false) {
    // 其他重建回执的 error 可能包含内部异常，只展示已知的保存提示。
    failed.push({ error: rebuild.error === modelKeyRebuildWarning ? modelKeyRebuildWarning : '资源已保存，路由重建失败' });
  }
  const balance = balanceRefreshWarning(result);
  if (balance && !options?.excludeBalance) failed.push({ error: balance });
  if (result.taskResult && typeof result.taskResult === 'object') {
    failed.push(...commandFailures(result.taskResult as Record<string, unknown>, options));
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

type CommandCompletion = {
  taskResult?: Record<string, unknown>;
  refreshedBalance: boolean;
  batchWarning?: string;
};

/** 单项保留原始任务回执。批量中某项不可读时，其余连接的结果仍要显示。 */
export function waitForCommandTasks(
  result: Record<string, unknown>,
  read: (jobId: string, options: { signal: AbortSignal }) => Promise<unknown>,
  signal: AbortSignal,
): Promise<CommandCompletion> | null {
  const wait = (jobId: string) => waitForTask(() => read(jobId, { signal }), signal);
  if (typeof result.jobId === 'string') {
    return wait(result.jobId).then((taskResult) => ({ taskResult, refreshedBalance: taskResult.refreshedBalance === true }));
  }
  if (!result.batch || !Array.isArray(result.items)) return null;
  const jobs = result.items.flatMap((item) => {
    if (!isRecord(item) || item.status !== 'created' || typeof item.jobId !== 'string') return [];
    const name = asTrimmedString(item.username) || `#${item.id}`;
    return [{ jobId: item.jobId, name: name.length > 28 ? `${name.slice(0, 20)}…${name.slice(-6)}` : name }];
  });
  if (!jobs.length) return null;
  return mapWithConcurrency(jobs, 4, async ({ jobId, name }) => {
    try {
      const task = await wait(jobId);
      return { name, refreshed: task.refreshedBalance === true, balance: balanceRefreshWarning(task),
        other: commandWarnings(task, { excludeBalance: true })[0] };
    } catch (error) {
      if (signal.aborted) throw error;
      return { name, other: '暂时无法确认初始化结果，请稍后查看' };
    }
  }).then((rows) => {
    const separator = tr('；');
    let remaining = 3;
    const summarize = (field: 'balance' | 'other', title: string) => {
      const failed = rows.filter((row) => row[field]);
      if (!failed.length) return '';
      const summary = formatMessage(title, { count: failed.length });
      if (!remaining) return `${summary}…`;
      const details = failed.slice(0, remaining).map((row) => {
        const reason = tr(row[field]!);
        return `${row.name}: ${reason.length > 96 ? reason.slice(0, 95) + '…' : reason}`;
      });
      remaining -= details.length;
      if (failed.length > details.length) details.push('…');
      return `${summary}${tr('：')}${details.join(separator)}`;
    };
    return {
      refreshedBalance: rows.some((row) => row.refreshed),
      batchWarning: [
        summarize('balance', '{count} 个连接余额刷新失败'),
        summarize('other', '{count} 个连接的初始化需要检查'),
      ].filter(Boolean).join(separator),
    };
  });
}
