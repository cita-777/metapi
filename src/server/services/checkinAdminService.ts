import { createHash } from 'node:crypto';
import {
  checkinScheduleSchema, checkinTaskResultSchema, checkinTriggerSchema,
} from '../../shared/checkinAdminContracts.js';
import { config } from '../config.js';
import { startBackgroundTask, summarizeCheckinResults } from './backgroundTaskService.js';
import {
  checkinAccount, readCheckinTargets, runCheckinBatch, type CheckinBatchClaim, type CheckinBatchMember,
} from './checkinService.js';
import { classifyFailureReason } from './failureReasonService.js';
import { getResolvedTimeZone } from './localTimeService.js';
import { RuntimeSettingsValidationError } from './runtimeSettingRegistry.js';
import { saveRuntimeSettings } from './runtimeSettingsService.js';

type ActiveBatchMember = CheckinBatchClaim & { batches: number };
const activeBatchMembers = new Map<string, ActiveBatchMember>();

async function runAdminBatch(scopeKey: string, targets: CheckinBatchMember[]) {
  // 改设置会创建新任务，但同范围、同身份仍共享领取回执。每个批次保留自己的执行条件。
  // 排队前就登记所有成员，避免等待同站前一个账号时，另一批次先结束并释放了回执。
  const members = targets.map((target) => {
    const memberKey = `${scopeKey}:${target.identityKey}`;
    const claim: ActiveBatchMember = activeBatchMembers.get(memberKey) ?? { batches: 0 };
    claim.batches++;
    activeBatchMembers.set(memberKey, claim);
    return { ...target, memberKey, claim };
  });
  try {
    return await runCheckinBatch(members, config.checkinScheduleMode);
  } finally {
    for (const { memberKey, claim } of members) {
      if (--claim.batches === 0) activeBatchMembers.delete(memberKey);
    }
  }
}

/** 唯一的命令入口。重连只使用 taskId 观察原任务，永远不通过此函数恢复。 */
export async function triggerAdminCheckin(input: unknown) {
  const parsed = checkinTriggerSchema.safeParse(input);
  if (!parsed.success) {
    throw Object.assign(new Error('签到账号范围无效，最多 500 项'), { code: 'invalid_input', statusCode: 400 });
  }
  const scope = parsed.data;
  const single = 'accountId' in scope ? scope.accountId : undefined;
  const accountIds = 'accountIds' in scope && scope.accountIds
    ? [...new Set(scope.accountIds)].sort((a, b) => a - b) : undefined;
  const targets = await readCheckinTargets({ accountId: single, accountIds }).catch(() => {
    throw new Error('无法读取签到账号');
  });
  // 先固定本次操作的身份和设置，再决定是否复用任务。只观察 taskId 不会重新取数。
  const scopeKey = single ? `single:${single}` : accountIds ? `batch:${accountIds.join(',')}` : 'all';
  const fingerprint = createHash('sha256').update(targets.map(({ key }) => key).join(',')).digest('hex');
  const { task, reused } = startBackgroundTask({
    type: 'checkin', title: single ? '账号签到' : '全部账号签到',
    // 旧路由的任务回执形状不同。跨入口只在 checkinAccount 内共享领取。
    dedupeKey: `admin-checkin:${scopeKey}:${fingerprint}`,
    successMessage: ({ result }) => {
      const { summary } = checkinTaskResultSchema.parse(result);
      return `签到批次完成：总计 ${summary.total}，成功 ${summary.success}，跳过 ${summary.skipped}，失败 ${summary.failed}`;
    },
  }, async () => {
    try {
      const rows = single
        ? [{ accountId: single, result: await checkinAccount(single, {
          trigger: 'manual', scheduleMode: config.checkinScheduleMode, expectedTarget: targets[0]?.key ?? null,
        }) }]
        : await runAdminBatch(scopeKey, targets);
      const results = rows.map(({ accountId, result }) => {
        const status = 'status' in result ? result.status : 'failed';
        // 任务会保留到过期。只保留结果分类和可展示的原因，详情由日志查询提供。
        const reason = classifyFailureReason({ status, message: result.message });
        const fallback = status === 'success' ? '签到成功' : status === 'skipped' ? '签到已跳过' : '签到失败';
        return { accountId, status, message: reason.code === 'unknown_error' ? fallback : reason.title };
      });
      return checkinTaskResultSchema.parse({ summary: summarizeCheckinResults(rows), results });
    } catch {
      // 上游或驱动的异常可能带有凭据。未知结果只能核对日志，不能重新发起签到。
      throw new Error('未确认签到成功');
    }
  });
  return { taskId: task.id, reused };
}

export async function saveAdminCheckinSchedule(input: unknown, currentAdminIp: string) {
  const parsed = checkinScheduleSchema.safeParse(input);
  if (!parsed.success) throw new RuntimeSettingsValidationError('签到排程参数无效');
  const schedule = parsed.data;
  try {
    // 沿用运行时注册表的 Cron 校验、串行持久化和调度器。只修改所选模式的设置。
    const saved = await saveRuntimeSettings({
      checkinScheduleMode: schedule.mode,
      ...(schedule.mode === 'cron' ? { checkinCron: schedule.cron } : { checkinIntervalHours: schedule.intervalHours }),
    }, currentAdminIp);
    const pending = saved.application.pendingFields.some((field) => saved.persistedFields.includes(field));
    return {
      committed: true, application: pending ? 'pending' : 'applied', serverTimeZone: getResolvedTimeZone(), ...schedule,
    } as const;
  } catch (error) {
    if (error instanceof RuntimeSettingsValidationError) throw new RuntimeSettingsValidationError('签到排程参数无效');
    throw Object.assign(new Error('签到排程保存结果未确认'), { code: 'unconfirmed', statusCode: 500 });
  }
}
