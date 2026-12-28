import type { AccountInitialization } from '../../shared/adminAccountSchemas.js';
import type { convergeAccountMutation } from './accountMutationWorkflow.js';

/** 只返回已提交连接的后续结果。模型请求即使已执行也可能失败，不能只看 refreshed。 */
export function accountInitializationResult(
  result: Awaited<ReturnType<typeof convergeAccountMutation>>,
  requested: { balance: boolean; models: boolean; tokenSyncFailed?: boolean },
): AccountInitialization {
  const failedSteps: Extract<AccountInitialization, { status: 'failed' }>['failedSteps'] = [];
  if (requested.tokenSyncFailed) failedSteps.push('tokens');
  if (requested.balance && !result.refreshedBalance) failedSteps.push('balance');
  if (requested.models && result.modelRefreshResult?.status !== 'success') failedSteps.push('models');
  if (result.routeRebuildRequested && !result.rebuiltRoutes) failedSteps.push('routes');
  if (failedSteps.length) return { status: 'failed', failedSteps };
  // 停用换绑只清理路由，清理成功后仍表示账号数据初始化已跳过。
  return { status: requested.balance || requested.models ? 'completed' : 'skipped' };
}
