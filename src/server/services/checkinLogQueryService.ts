import { listCheckinLogsPageSchema, listCheckinLogsQuerySchema } from '../../shared/checkinAdminContracts.js';
import { describeCheckinLog } from './checkinLogService.js';
import { readCheckinLogReward } from './checkinRewardParser.js';
import { queryCheckinLogs } from './operationsRecordService.js';

// 日志以 UTC 整秒保存。[from, to) 的两个边界都要向上取整，避免截断毫秒后错选一秒。
function secondBoundary(value: string | undefined) {
  return value && new Date(Math.ceil(Date.parse(value) / 1000) * 1000).toISOString();
}

/** L01。只读取日志和当前重试资格，不接触签到执行器或任务队列。 */
export async function listCheckinLogs(input: unknown = {}) {
  const parsed = listCheckinLogsQuerySchema.safeParse(input);
  if (!parsed.success) {
    throw Object.assign(new Error('签到查询参数无效'), { code: 'invalid_input', statusCode: 400 });
  }
  const { includeDetached, from, to, ...filters } = parsed.data;
  try {
    const page = await queryCheckinLogs({
      ...filters, from: secondBoundary(from), to: secondBoundary(to), level: 'all', read: 'all',
    }, { includeDetached });
    const items = page.items.map((row) => {
      const { presetLabel, outcomeLabel } = describeCheckinLog(row);
      const reward = row.status === 'success' ? readCheckinLogReward(row) : null;
      return { ...row, presetLabel, outcomeLabel, balanceReward: reward?.kind === 'balance' ? reward.amount : 0 };
    });
    return listCheckinLogsPageSchema.parse({ ...page, items });
  } catch {
    throw Object.assign(new Error('签到日志读取失败'), { code: 'query_failed', statusCode: 500 });
  }
}
