import { adminAccountSchemas as schemas } from '../../../shared/adminAccountSchemas.js';
import { accountOperations } from '../../../shared/accountOperations.js';
import { requestError } from '../../contracts/adminHttp.js';
import type { bindAdminOperation } from './adminHttp.js';

const errors = {
  404: { description: '站点或连接不存在', schema: requestError },
  409: { description: '身份、站点或操作已变更，请先核实', schema: requestError },
  422: { description: '凭据未通过验证或平台不支持', schema: requestError },
};
function operation<K extends keyof typeof accountOperations>(operationId: K) {
  return { ...accountOperations[operationId], operationId, action: 'accounts.' + operationId, auth: 'admin' as const };
}

// 只有固定诊断可以出现在响应中，上游原文、数据库错误或任意异常消息都不能返回。
async function failure(error: unknown) {
  const { accountFailure } = await import('../../services/accountSessionService.js');
  return accountFailure(error);
}

export function bindAccountOperations(bind: typeof bindAdminOperation) {
  return [
    bind({
      ...operation('listAccounts'), query: schemas.listAccounts.query,
      responses: { 200: { description: '连接与站点快照，金额为美元', schema: schemas.listAccounts.response } },
    }, async ({ query }) => {
      const { listAccounts } = await import('../../services/accountSessionService.js');
      return { status: 200 as const, body: await listAccounts(query) };
    }),
    bind({
      ...operation('verifyAccount'), body: schemas.verifyAccount.body,
      responses: { 200: { description: '验证结论，未通过时含原因', schema: schemas.verifyAccount.response }, 404: errors[404], 409: errors[409], 422: errors[422] },
    }, async ({ body }, request) => {
      const { getRequestClientIp } = await import('../../middleware/clientIp.js');
      const { createRateLimitCheck } = await import('../../middleware/requestRateLimit.js');
      const checkVerification = createRateLimitCheck({ bucket: 'accounts-verify-token', max: 5, windowMs: 60_000 });
      const limit = checkVerification(getRequestClientIp(request));
      if (!limit.allowed) return { status: 429 as const, body: { error: '请求过于频繁，请稍后再试' }, retryAfter: limit.retryAfterSec };
      limit.record();
      const { verifyAccount } = await import('../../services/accountSessionService.js');
      try { return { status: 200 as const, body: await verifyAccount(body) }; } catch (error) { return failure(error); }
    }),
    bind({
      ...operation('createAccount'), body: schemas.createAccount.body,
      responses: { 201: { description: '已保存的连接与独立初始化结果', schema: schemas.createAccount.response }, 404: errors[404], 409: errors[409], 422: errors[422] },
    }, async ({ body }) => {
      const { createAccount } = await import('../../services/accountSessionService.js');
      try { return { status: 201 as const, body: await createAccount(body) }; } catch (error) { return failure(error); }
    }),
    bind({
      ...operation('replaceAccountSession'), params: schemas.replaceAccountSession.params, body: schemas.replaceAccountSession.body,
      responses: { 200: { description: '已验证的同一身份与刷新结果', schema: schemas.replaceAccountSession.response }, 404: errors[404], 409: errors[409], 422: errors[422] },
    }, async ({ params, body }) => {
      const { replaceAccountSession } = await import('../../services/accountSessionService.js');
      try { return { status: 200 as const, body: await replaceAccountSession(params.id, body) }; } catch (error) { return failure(error); }
    }),
  ];
}
