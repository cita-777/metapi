import { useState } from 'react';
import { getAuthSession } from '../../../../authSession';
import { isRecord } from '../../../../valueHelpers';
import { invalidateDomains } from '@/app/domainResources';
import { commandResult, type ManagementAccount } from '../management/resourceQueries';
import { api, awaitTask, useOperationsAction } from '../operations/useOperations';
import { checksIn } from './checkinPresentation';

interface Outcome {
  id: number;
  result: 'done' | 'skipped' | 'failed';
  message: string;
}

function readOutcome(id: number, value: unknown): Outcome {
  const { status, success, skipped, message } = isRecord(value) ? value : {};
  return {
    id,
    result: skipped === true || status === 'skipped' ? 'skipped' : success === true ? 'done' : 'failed',
    message: typeof message === 'string' ? message : '',
  };
}

/** 签到的结果：没签上的逐个写明是哪个连接、为什么；只签一个时，跳过也说明原因。 */
function summarize(outcomes: readonly Outcome[], nameOf: (id: number) => string) {
  const failed = outcomes.filter(({ result }) => result === 'failed');
  const skipped = outcomes.filter(({ result }) => result === 'skipped');
  const list = (items: readonly Outcome[]) =>
    items.map(({ id, result, message }) => ({
      name: nameOf(id),
      message: message || (result === 'skipped' ? '已跳过' : '签到失败'),
    }));
  if (outcomes.length === 1 && skipped.length === 1) return { message: '没有签到', failedItems: list(skipped) };
  if (failed.length > 0 && failed.length === outcomes.length) return { message: '签到失败', failedItems: list(failed) };
  const message = [
    '签到已完成',
    failed.length > 0 && `失败 ${failed.length} 个`,
    skipped.length > 0 && `跳过 ${skipped.length} 个`,
  ].filter(Boolean).join('，');
  return { message, failedItems: list(failed) };
}

/** 签到一个、几个或全部连接。进度和结果是同一条浮动提示，离开页面也会做完。 */
export function useCheckin(accounts: readonly ManagementAccount[] | undefined) {
  const { run, busy } = useOperationsAction({ floating: true });
  const [checking, setChecking] = useState<readonly number[]>([]);
  const nameOf = (id: number) => accounts?.find((account) => account.id === id)?.displayName || `#${id}`;
  return {
    busy,
    /** 正在签到的连接。 */
    checking,
    /** 不传 ids 时签到全部。 */
    checkin: (ids?: readonly number[]) => {
      if (busy) return;
      setChecking(ids ?? accounts?.filter(checksIn).map(({ id }) => id) ?? []);
      const session = getAuthSession();
      void run(
        async (options, say) => {
          say('正在签到…');
          const [only, ...rest] = ids ?? [];
          if (only !== undefined && rest.length === 0)
            return { success: true, ...summarize([readOutcome(only, await api.triggerCheckin(only, options))], nameOf) };
          const started = commandResult(
            await (ids ? api.triggerCheckinBatch([...ids], options) : api.triggerCheckinAll(options)),
          );
          // 签完一个，记录里就多一条，页面上的灯跟着一盏一盏亮。
          const showDone = () => invalidateDomains(['checkin'], session);
          const { results } =
            typeof started.jobId === 'string' ? await awaitTask(started.jobId, options, showDone) : started;
          const outcomes = (Array.isArray(results) ? results : [])
            .filter(isRecord)
            .map((row) => readOutcome(Number(row.accountId), row.result));
          return { success: true, ...summarize(outcomes, nameOf) };
        },
        ['checkin', 'accounts', 'sites'],
      ).finally(() => setChecking([]));
    },
  };
}
