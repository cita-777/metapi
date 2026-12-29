import { useState } from 'react';
import { BATCH_ID_LIMIT, batchIdSchema } from '../../../../../shared/batchWrite.js';
import { checkinTaskResultSchema, type CheckinRetryTarget } from '../../../../../shared/checkinAdminContracts.js';
import type { ApiRequestOptions } from '../../../../api';
import { isAbortError } from '../../../../components/useAsyncResource';
import type { WaitForTask } from '../../../../domain/commandResult';
import { TaskUnverifiedError } from '../../../../domain/taskSubscription';
import type { ManagementAccount } from '../management/resourceQueries';
import { api, InterruptedBatch, useOperationsAction } from '../operations/useOperations';
import { checksIn } from './checkinPresentation';

type CheckinSelection = readonly number[] | { retryTargets: CheckinRetryTarget[] };
const selectedIds = (selection?: CheckinSelection) =>
  selection && 'retryTargets' in selection ? selection.retryTargets.map(target => target.accountId) : selection;

/** 每批只提交一次。断流时只由任务观察器带原 taskId 重连。 */
export async function runCheckin(
  selection: CheckinSelection | undefined, options: ApiRequestOptions, say: (message: string) => void,
  wait: WaitForTask, nameOf: (id: number) => string,
) {
  say('正在签到…');
  const retry = selection && 'retryTargets' in selection;
  const ids = selectedIds(selection);
  const selected = ids && [...new Set(batchIdSchema.array().min(1).parse(ids))];
  const submit = async (scope: Parameters<typeof api.checkin.trigger>[0], batch?: number[]) => {
    options.signal?.throwIfAborted();
    const { taskId } = await api.checkin.trigger(scope, options);
    const receipt = checkinTaskResultSchema.safeParse(await wait(taskId));
    if (!receipt.success) throw new TaskUnverifiedError();
    const { results } = receipt.data;
    if (batch && (results.length !== batch.length || results.some(row => !batch.includes(row.accountId)))) {
      throw new TaskUnverifiedError();
    }
    return results;
  };
  const results: Awaited<ReturnType<typeof submit>> = [];
  const list = (status: 'failed' | 'skipped') => results.filter(row => row.status === status)
    .map(({ accountId, message }) => ({ name: nameOf(accountId), message: message || (status === 'skipped' ? '已跳过' : '签到失败') }));
  if (retry) {
    // L01 已限制为一批。即使只剩一个失败项，也要提交原记录，沿用批次资格。
    results.push(...await submit(selection, selected));
  } else if (selected) {
    for (let offset = 0; offset < selected.length; offset += BATCH_ID_LIMIT) {
      const batch = selected.slice(offset, offset + BATCH_ID_LIMIT);
      const scope = ids?.length === 1 ? { accountId: batch[0]! } : { accountIds: batch };
      try {
        results.push(...await submit(scope, batch));
      } catch (error) {
        if (!results.length || isAbortError(error)) throw error;
        throw new InterruptedBatch(error, `签到已中断，已确认 ${results.length}/${selected.length} 个连接的结果`, [
          ...list('failed'), ...list('skipped'),
        ]);
      }
    }
  } else results.push(...await submit({}));
  const failed = list('failed');
  const skipped = list('skipped');
  if (skipped.length === results.length) return { message: '没有签到', failedItems: skipped };
  if (failed.length === results.length) return { message: '签到失败', failedItems: failed };
  const message = [
    '签到已完成',
    failed.length > 0 && `失败 ${failed.length} 个`,
    skipped.length > 0 && `跳过 ${skipped.length} 个`,
  ].filter(Boolean).join('，');
  return { message, failedItems: retry ? [...failed, ...skipped] : failed };
}

export function useCheckin(accounts: readonly ManagementAccount[] | undefined) {
  const { run, busy } = useOperationsAction({ floating: true });
  const [checking, setChecking] = useState<readonly number[]>([]);
  const nameOf = (id: number) => accounts?.find((account) => account.id === id)?.displayName || `#${id}`;
  return {
    busy,
    checking,
    checkin: (selection?: CheckinSelection) => {
      if (busy) return;
      setChecking(selectedIds(selection) ?? accounts?.filter(checksIn).map(({ id }) => id) ?? []);
      void run(
        (options, say, wait) => runCheckin(selection, options, say, wait, nameOf),
        ['checkin', 'accounts', 'sites'],
      ).finally(() => setChecking([]));
    },
  };
}
