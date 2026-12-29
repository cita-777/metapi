import { checkinLogOperation } from '../../../shared/checkinAdminContracts.js';
import type { bindAdminOperation } from './adminHttp.js';

export function bindCheckinLogs(bind: typeof bindAdminOperation) {
  const { response, ...operation } = checkinLogOperation;
  return bind({
    ...operation, operationId: 'listCheckinLogs', action: 'checkin.listLogs', auth: 'admin',
    responses: { 200: { description: '签到记录、同范围汇总及可重试连接，余额奖励为美元', schema: response } },
  }, async ({ query }) => {
    const { listCheckinLogs } = await import('../../services/checkinLogQueryService.js');
    return { status: 200 as const, body: await listCheckinLogs(query) };
  });
}
