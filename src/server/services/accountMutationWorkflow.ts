import { errorMessage } from '../shared/errors.js';
import { isMaskedTokenValue } from '../shared/maskedToken.js';
import { balanceSkipMessages, initialBalanceWarning } from './failureReasonService.js';
import { refreshBalance } from './balanceService.js';
import {
  ensureDefaultTokenForAccount,
  getPreferredAccountToken,
  syncTokensFromUpstream,
  withAccountTokenSyncLock,
  type NewAccountTokenOptions,
  type UpstreamApiToken,
} from './accountTokenService.js';
import {
  refreshModelsForAccount,
  type ModelRefreshResult,
} from './modelService.js';
import * as routeRefreshWorkflow from './routeRefreshWorkflow.js';

export type CoverageBatchRebuildResult =
  | { success: true; result: Awaited<ReturnType<typeof routeRefreshWorkflow.rebuildRoutesOnly>> }
  | { success: false; error: string };

export async function rebuildRoutesBestEffort(): Promise<boolean> {
  return routeRefreshWorkflow.rebuildRoutesBestEffort();
}

export async function convergeAccountMutation(input: {
  accountId: number;
  expectedIdentityRevision?: number;
  newTokenOptions?: NewAccountTokenOptions;
  /** 调用方已经持有 `withAccountTokenSyncLock`。 */
  holdsTokenSyncLock?: boolean;
  preferredApiToken?: string | null;
  /** `preferredApiToken` 是用户自己填写的，不是从站点读到的。 */
  preferredApiTokenChosenByUser?: boolean;
  defaultTokenSource?: string;
  ensurePreferredTokenBeforeSync?: boolean;
  upstreamTokens?: UpstreamApiToken[];
  refreshBalance?: boolean;
  initializing?: boolean;
  refreshModels?: boolean;
  allowInactiveModelRefresh?: boolean;
  rebuildRoutes?: boolean;
  continueOnError?: boolean;
}): Promise<{
  defaultTokenId: number | null;
  defaultTokenSaveFailed: boolean;
  tokenSync: Awaited<ReturnType<typeof syncTokensFromUpstream>> | null;
  refreshedBalance: boolean;
  balanceWarning?: string;
  refreshedModels: boolean;
  routeRebuildRequested: boolean;
  rebuiltRoutes: boolean;
  balanceResult: Awaited<ReturnType<typeof refreshBalance>> | null;
  modelRefreshResult: ModelRefreshResult | null;
  rebuildResult: Awaited<ReturnType<typeof routeRefreshWorkflow.rebuildRoutesOnly>> | null;
}> {
  const result = {
    defaultTokenId: null as number | null,
    tokenSync: null as Awaited<ReturnType<typeof syncTokensFromUpstream>> | null,
    refreshedBalance: false,
    refreshedModels: false,
    routeRebuildRequested: input.rebuildRoutes === true,
    rebuiltRoutes: false,
    balanceResult: null as Awaited<ReturnType<typeof refreshBalance>> | null,
    modelRefreshResult: null as ModelRefreshResult | null,
    rebuildResult: null as Awaited<ReturnType<typeof routeRefreshWorkflow.rebuildRoutesOnly>> | null,
  };

  const { preferredApiToken, upstreamTokens, expectedIdentityRevision } = input;
  const defaultTokenOptions = { name: 'default', source: input.defaultTokenSource || 'manual', expectedIdentityRevision, ...(input.preferredApiTokenChosenByUser ? { chosenByUser: true } : {}) };
  let balanceWarning: string | undefined;
  const runStep = async <T>(step: string, fn: () => Promise<T>, onFailure?: (error: unknown) => void): Promise<T | null> => {
    if (!input.continueOnError) return fn();
    try {
      return await fn();
    } catch (error) {
      if (onFailure) onFailure(error);
      else console.warn(`[AccountMutation] 账号 #${input.accountId} 的 ${step} 失败`, error instanceof Error ? error.name : typeof error);
      return null;
    }
  };

  const maskedDefault = isMaskedTokenValue(preferredApiToken);
  let defaultTokenSaveCompleted = false;
  const ensurePreferredToken = async () => {
    // 打码占位不能保存为默认令牌，也不能把它的空结果当成有意保留停用选择。
    if (!preferredApiToken?.trim() || maskedDefault) return;
    await runStep('ensureDefaultTokenForAccount', async () => {
      const id = await ensureDefaultTokenForAccount(input.accountId, preferredApiToken, defaultTokenOptions);
      // 保留用户停用选择时允许返回 null，之后的同步也可能另选默认令牌。
      defaultTokenSaveCompleted = true;
      if (id != null) result.defaultTokenId = id;
    });
  };
  const importTokens = async () => {
    if (input.ensurePreferredTokenBeforeSync) await ensurePreferredToken();
    if (upstreamTokens?.length) {
      const tokenSync = await runStep('syncTokensFromUpstream', () => {
        if (expectedIdentityRevision === undefined && !input.newTokenOptions) {
          return syncTokensFromUpstream(input.accountId, upstreamTokens);
        }
        return syncTokensFromUpstream(input.accountId, upstreamTokens, expectedIdentityRevision, input.newTokenOptions);
      });
      if (tokenSync) {
        result.tokenSync = tokenSync;
        result.defaultTokenId = tokenSync.defaultTokenId ?? result.defaultTokenId;
      }
    }
    if (!input.ensurePreferredTokenBeforeSync) await ensurePreferredToken();
  };
  if (upstreamTokens?.length || preferredApiToken?.trim()) {
    // 只锁导入令牌这一步：后面的模型刷新自己也要用这把锁。用户自己填写的 Key 不用排队。
    if (input.holdsTokenSyncLock || input.preferredApiTokenChosenByUser) await importTokens();
    else await runStep('importTokens', () => withAccountTokenSyncLock(input.accountId, importTokens));
  }

  if (input.refreshBalance) {
    const balanceResult = await runStep('refreshBalance', () =>
      expectedIdentityRevision === undefined
        ? refreshBalance(input.accountId)
        : refreshBalance(input.accountId, expectedIdentityRevision),
      input.initializing ? (error) => { balanceWarning = initialBalanceWarning(error); } : undefined);
    if (balanceResult) {
      result.balanceResult = balanceResult;
      if (balanceResult.skipped) {
        if (input.initializing && balanceResult.reason === 'site_disabled') {
          balanceWarning = '连接已保存，站点已禁用，未刷新余额';
        } else if (input.initializing && balanceResult.reason === 'identity_changed') {
          balanceWarning = `连接已保存，余额未刷新。${balanceSkipMessages.identity_changed}`;
        }
      } else {
        result.refreshedBalance = true;
      }
    }
  }

  if (input.refreshModels) {
    const modelRefreshResult = await runStep('refreshModelsForAccount', () => (
      input.allowInactiveModelRefresh || expectedIdentityRevision !== undefined
        ? refreshModelsForAccount(input.accountId, { allowInactive: input.allowInactiveModelRefresh, expectedIdentityRevision })
        : refreshModelsForAccount(input.accountId)
    ));
    if (modelRefreshResult) {
      result.modelRefreshResult = modelRefreshResult;
      result.refreshedModels = modelRefreshResult.refreshed === true;
    }
  }

  if (result.routeRebuildRequested) {
    const rebuildResult = await runStep('rebuildRoutesOnly', () => routeRefreshWorkflow.rebuildRoutesOnly());
    if (rebuildResult) {
      result.rebuildResult = rebuildResult;
      result.rebuiltRoutes = true;
    }
  }

  // 首次验证可能没读到 Key，直到后台同步才拿到占位。已匹配到手动停用的完整令牌不属于待补全。
  // 模型发现或用户可能已补全，按最终可用令牌判断。完整令牌的写入错误仍单独报告。
  const needsCompleteToken = maskedDefault
    || (input.initializing && !preferredApiToken?.trim() && (result.tokenSync?.maskedPending ?? 0) > 0);
  if (needsCompleteToken) {
    const fallback = await runStep('getPreferredAccountToken', () => getPreferredAccountToken(input.accountId));
    result.defaultTokenId = fallback?.token.trim()
      && (expectedIdentityRevision === undefined || fallback.accountIdentityRevision === expectedIdentityRevision)
      ? fallback.id : null;
  }
  return {
    ...result,
    defaultTokenSaveFailed: needsCompleteToken
      ? result.defaultTokenId === null
      : Boolean(preferredApiToken?.trim()) && !defaultTokenSaveCompleted,
    ...(balanceWarning && { balanceWarning }),
  };
}

export async function refreshAccountCoverageBatch<TFailure>(input: {
  accountIds: number[];
  batchSize: number;
  mapFailure: (accountId: number, errorMessage: string) => TFailure;
}): Promise<{
  refresh: Array<ModelRefreshResult | TFailure>;
  rebuild: CoverageBatchRebuildResult | null;
}> {
  if (!Number.isInteger(input.batchSize) || input.batchSize <= 0) {
    throw new Error('batchSize must be a positive integer');
  }

  const batchSize = input.batchSize;
  const uniqueAccountIds = Array.from(new Set(
    input.accountIds.filter((id) => Number.isFinite(id) && id > 0),
  ));

  if (uniqueAccountIds.length === 0) {
    return { refresh: [], rebuild: null };
  }

  const refresh: Array<ModelRefreshResult | TFailure> = [];
  for (let offset = 0; offset < uniqueAccountIds.length; offset += batchSize) {
    const batch = uniqueAccountIds.slice(offset, offset + batchSize);
    const settled = await Promise.allSettled(
      batch.map(async (accountId) => refreshModelsForAccount(accountId)),
    );
    settled.forEach((entry, index) => {
      if (entry.status === 'fulfilled') {
        refresh.push(entry.value);
        return;
      }

      refresh.push(input.mapFailure(batch[index], errorMessage(entry.reason || '刷新模型覆盖失败')));
    });
  }

  try {
    return {
      refresh,
      rebuild: {
        success: true,
        result: await routeRefreshWorkflow.rebuildRoutesOnly(),
      },
    };
  } catch (error) {
    return {
      refresh,
      rebuild: {
        success: false,
        error: errorMessage(error || '重建路由失败'),
      },
    };
  }
}
