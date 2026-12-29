import { TRPCError } from '@trpc/server';
import { listBalanceConversions } from '../services/accountSessionService.js';
import { createRateLimitCheck } from '../middleware/requestRateLimit.js';
import * as services from '../services/adminAccountService.js';
import { ResourceIdentityError, changeAccountIdentity } from '../services/accountIdentityService.js';
import { AccountLoginError } from '../services/accountLoginWorkflow.js';
import { AccountUpdateConflictError } from '../services/accountIdentityTransaction.js';
import { AccountManualModelServiceError, addManualModelsToAccount, removeManualModelsFromAccount } from '../services/accountManualModelService.js';
import { AccountVerificationError } from '../services/accountVerificationDiagnostics.js';
import type { AccountServices } from './accounts.js';
import { AdminDiagnostic } from './trpc.js';

async function execute<T>(operation: () => Promise<T>) {
  try {
    return await operation();
  } catch (error) {
    if (error instanceof services.BalanceReadError) {
      throw new TRPCError({ code: error.statusCode === 409 ? 'CONFLICT' : 'UNPROCESSABLE_CONTENT', cause: new AdminDiagnostic(error.message) });
    }
    if (error instanceof AccountVerificationError) {
      throw new TRPCError({ code: 'UNPROCESSABLE_CONTENT', cause: new AdminDiagnostic(error.message, error.reason) });
    }
    if (error instanceof AccountUpdateConflictError && ['验证期间站点已变更，请重新打开表单', '该模型 Key 已停用，请先在令牌管理中启用', 'OAuth 授权或导入尚未完成，请稍后刷新连接列表再操作'].includes(error.message)) {
      throw new TRPCError({ code: 'CONFLICT', cause: new AdminDiagnostic(error.message) });
    }
    if (error instanceof ResourceIdentityError || error instanceof AccountLoginError
      || error instanceof AccountUpdateConflictError || error instanceof AccountManualModelServiceError) {
      throw new TRPCError({ code: error.statusCode === 404 ? 'NOT_FOUND' : error.statusCode === 409 ? 'CONFLICT'
        : error.statusCode === 422 ? 'UNPROCESSABLE_CONTENT' : 'BAD_REQUEST' });
    }
    throw error;
  }
}

const loginLimit = createRateLimitCheck({ bucket: 'accounts-login', max: 5, windowMs: 60_000 });

export const accountServices: AccountServices = {
  login(input, ip) {
    const check = loginLimit(ip);
    if (!check.allowed) throw new TRPCError({ code: 'TOO_MANY_REQUESTS' });
    check.record();
    return execute(() => services.login(input));
  },
  edit: input => execute(() => services.editAccount(input)),
  changeIdentity: ({ id, ...body }) => execute(() => changeAccountIdentity(id, body)),
  refreshCoverage: input => execute(() => services.refreshCoverage(input.id, input.expectedRevision)),
  batch: input => execute(() => services.batchAccounts(input)),
  refreshHealth: input => execute(() => services.refreshHealth(input.accountId, input.wait)),
  balanceConversions: input => execute(() => listBalanceConversions(input)),
  refreshBalance: input => execute(() => services.readBalance(input.id)),
  models: input => execute(() => services.readAccountModels(input.id)),
  addModels: ({ id, models }) => execute(async () => {
    await addManualModelsToAccount(id, models);
    return { id };
  }),
  removeModels: ({ id, models }) => execute(async () => {
    await removeManualModelsFromAccount(id, models);
    return { id };
  }),
};
