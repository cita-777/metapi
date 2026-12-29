import { modelKeyRebuildWarning } from '../../shared/siteConnectionModes.js';
import { mapWithConcurrency } from '../../shared/async.js';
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

/** 同一份失败明细供浮动提示逐条列出，也供表单合并成文字。 */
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
    if (item.status === 'created' && isRecord(item.initialization) && item.initialization.status === 'failed') {
      return commandFailures({ initialization: item.initialization }, options).map(row => ({ ...row, name: '#' + String(item.id) }));
    }
    if (item.status !== 'failed' && item.success !== false && !Array.isArray(result.failedItems)) return [];
    const id = item.id ?? item.accountId;
    // 批量添加 API Key 失败时没有连接 ID，按用户填写的行号从 1 起指出是哪一个。
    const name = id != null ? `#${String(id)}` : typeof item.index === 'number' ? `Key #${item.index + 1}` : String(item.name ?? '#');
    return [{ name, error: String(item.message ?? item.error ?? '操作失败') }];
  });
  if (Array.isArray(result.syncFailures)) {
    for (const row of result.syncFailures) if (isRecord(row)) failed.push({ error: String(row.message ?? '资源已保存，路由重建失败') });
  }
  const coverage = coverageRows(result);
  const failedCoverage = coverage.filter(row => row.status === 'failed');
  const init = result.initialization;
  if (isRecord(init) && init.status === 'failed' && Array.isArray(init.failedSteps)) {
    const messages: Record<string, string> = {
      schedule: '连接已保存，初始化任务未启动', tokens: '连接已保存，令牌同步失败', balance: '余额刷新失败',
      models: '模型覆盖刷新失败，可稍后重新发现模型', routes: '资源已保存，路由重建失败', quota: '额度刷新失败',
    };
    for (const step of init.failedSteps) {
      if (step === 'models' && failedCoverage.length || step === 'balance' && (options?.excludeBalance || balanceRefreshWarning(result))
        || step === 'routes' && isRecord(result.coverageRefresh) && result.coverageRefresh.rebuild) continue;
      failed.push({ error: messages[String(step)] ?? '连接已保存，初始化失败' });
    }
  }
  for (const row of failedCoverage) {
    const reason = asTrimmedString(row.errorMessage) || '模型覆盖刷新失败，可稍后重新发现模型';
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

export type WaitForTask = (taskId: unknown) => Promise<Record<string, unknown>>;

type CommandCompletion = {
  taskResult?: Record<string, unknown>;
  refreshedBalance: boolean;
  batchWarning?: string;
};

/** 单项保留原始任务回执。批量中某项不可读时，其余连接的结果仍要显示。 */
export function waitForCommandTasks(
  result: Record<string, unknown>,
  wait: WaitForTask,
  signal: AbortSignal,
): Promise<CommandCompletion> | null {
  if (isRecord(result.initialization) && result.initialization.status === 'queued') {
    return wait(result.initialization.taskId).then(taskResult => ({ taskResult, refreshedBalance: taskResult.refreshedBalance === true }));
  }
  if (typeof result.jobId === 'string' || result.queued === true) {
    return wait(result.jobId).then((taskResult) => ({ taskResult, refreshedBalance: taskResult.refreshedBalance === true }));
  }
  if (!result.batch || !Array.isArray(result.items)) return null;
  const jobs = result.items.flatMap((item) => {
    if (!isRecord(item) || item.status !== 'created') return [];
    const jobId = isRecord(item.initialization) && item.initialization.status === 'queued' ? item.initialization.taskId : item.jobId;
    if (typeof jobId !== 'string' && item.queued !== true) return [];
    const name = asTrimmedString(item.username) || `#${item.id}`;
    if (name.length <= 28) return [{ jobId, name }];
    const characters = Array.from(new Intl.Segmenter().segment(name), part => part.segment);
    return [{ jobId, name: characters.length > 28 ? `${characters.slice(0, 20).join('')}…${characters.slice(-6).join('')}` : name }];
  });
  if (!jobs.length) return null;
  return mapWithConcurrency(jobs, 4, async ({ jobId, name }) => {
    try {
      const task = await wait(jobId);
      return { name, refreshed: task.refreshedBalance === true, balance: balanceRefreshWarning(task),
        other: commandWarnings(task, { excludeBalance: true })[0] };
    } catch (error) {
      if (signal.aborted || (error instanceof Error && error.name === 'AbortError')) throw error;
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
