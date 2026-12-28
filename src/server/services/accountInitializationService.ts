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
  if (requested.models && !result.rebuiltRoutes) failedSteps.push('routes');
  if (failedSteps.length) return { status: 'failed', failedSteps };
  return { status: requested.balance || requested.models ? 'completed' : 'skipped' };
}
