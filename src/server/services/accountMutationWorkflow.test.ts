import '../test-fixtures/isolatedDb.js';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const ensureDefaultTokenForAccountMock = vi.fn();
const syncTokensFromUpstreamMock = vi.fn();
const refreshBalanceMock = vi.fn();
const refreshModelsForAccountMock = vi.fn();
const rebuildTokenRoutesFromAvailabilityMock = vi.fn();

vi.mock('./accountTokenService.js', () => ({
  ensureDefaultTokenForAccount: (...args: unknown[]) => ensureDefaultTokenForAccountMock(...args),
  syncTokensFromUpstream: (...args: unknown[]) => syncTokensFromUpstreamMock(...args),
  withAccountTokenSyncLock: (_accountId: number, operation: () => Promise<unknown>) => operation(),
}));

vi.mock('./balanceService.js', () => ({
  refreshBalance: (...args: unknown[]) => refreshBalanceMock(...args),
}));

vi.mock('./modelService.js', () => ({
  refreshModelsForAccount: (...args: unknown[]) => refreshModelsForAccountMock(...args),
  rebuildTokenRoutesFromAvailability: (...args: unknown[]) => rebuildTokenRoutesFromAvailabilityMock(...args),
}));

describe('accountMutationWorkflow', () => {
  beforeEach(() => {
    ensureDefaultTokenForAccountMock.mockReset();
    syncTokensFromUpstreamMock.mockReset();
    refreshBalanceMock.mockReset();
    refreshModelsForAccountMock.mockReset();
    rebuildTokenRoutesFromAvailabilityMock.mockReset();
  });

  it('can ensure a preferred token before syncing upstream tokens', async () => {
    ensureDefaultTokenForAccountMock.mockResolvedValue(10);
    syncTokensFromUpstreamMock.mockResolvedValue({ total: 2, created: 1, updated: 1 });
    refreshBalanceMock.mockResolvedValue({ balance: 1 });
    refreshModelsForAccountMock.mockResolvedValue({ accountId: 1, refreshed: true });
    rebuildTokenRoutesFromAvailabilityMock.mockResolvedValue({ createdRoutes: 1 });

    const { convergeAccountMutation } = await import('./accountMutationWorkflow.js');
    const upstreamTokens = [{ name: 'default', key: 'sk-upstream', enabled: true }];
    const result = await convergeAccountMutation({
      accountId: 1,
      preferredApiToken: 'sk-preferred',
      defaultTokenSource: 'manual',
      ensurePreferredTokenBeforeSync: true,
      upstreamTokens,
      refreshBalance: true,
      refreshModels: true,
      rebuildRoutes: true,
    });

    expect(ensureDefaultTokenForAccountMock).toHaveBeenCalledWith(1, 'sk-preferred', {
      name: 'default',
      source: 'manual',
    });
    expect(syncTokensFromUpstreamMock).toHaveBeenCalledWith(1, upstreamTokens);
    expect(refreshBalanceMock).toHaveBeenCalledWith(1);
    expect(refreshModelsForAccountMock).toHaveBeenCalledWith(1);
    expect(rebuildTokenRoutesFromAvailabilityMock).toHaveBeenCalledTimes(1);
    expect(ensureDefaultTokenForAccountMock.mock.invocationCallOrder[0]).toBeLessThan(
      syncTokensFromUpstreamMock.mock.invocationCallOrder[0]!,
    );
    expect(result.defaultTokenId).toBe(10);
    expect(result.tokenSync).toEqual({ total: 2, created: 1, updated: 1 });
    expect(result.refreshedBalance).toBe(true);
    expect(result.refreshedModels).toBe(true);
    expect(result.rebuiltRoutes).toBe(true);
  });

  it('falls back to ensuring the preferred token when upstream tokens are absent', async () => {
    ensureDefaultTokenForAccountMock.mockResolvedValue(22);

    const { convergeAccountMutation } = await import('./accountMutationWorkflow.js');
    const result = await convergeAccountMutation({
      accountId: 2,
      preferredApiToken: 'sk-fallback',
      defaultTokenSource: 'sync',
    });

    expect(syncTokensFromUpstreamMock).not.toHaveBeenCalled();
    expect(ensureDefaultTokenForAccountMock).toHaveBeenCalledWith(2, 'sk-fallback', {
      name: 'default',
      source: 'sync',
    });
    expect(result.defaultTokenId).toBe(22);
    expect(result.tokenSync).toBeNull();
    expect(result.defaultTokenSaveFailed).toBe(false);
  });

  it('后续同步选出默认令牌也不能掩盖先前的保存错误', async () => {
    ensureDefaultTokenForAccountMock.mockRejectedValueOnce(new Error('fixture'));
    syncTokensFromUpstreamMock.mockResolvedValueOnce({ defaultTokenId: 17 });
    const { convergeAccountMutation } = await import('./accountMutationWorkflow.js');
    const result = await convergeAccountMutation({
      accountId: 2, preferredApiToken: 'preferred', ensurePreferredTokenBeforeSync: true,
      upstreamTokens: [{ key: 'other' }], continueOnError: true,
    });
    expect(result).toMatchObject({ defaultTokenId: 17, defaultTokenSaveFailed: true });
  });

  it('保留原有停用选择时没有默认令牌，不误报保存异常', async () => {
    ensureDefaultTokenForAccountMock.mockResolvedValueOnce(null);
    const { convergeAccountMutation } = await import('./accountMutationWorkflow.js');
    const result = await convergeAccountMutation({ accountId: 2, preferredApiToken: 'disabled', continueOnError: true });
    expect(result).toMatchObject({ defaultTokenId: null, defaultTokenSaveFailed: false });
  });

  it('continues through later refresh steps when continueOnError is enabled', async () => {
    refreshBalanceMock.mockRejectedValue(new Error('balance failed'));
    refreshModelsForAccountMock.mockResolvedValue({ accountId: 3, refreshed: true });
    rebuildTokenRoutesFromAvailabilityMock.mockResolvedValue({ createdRoutes: 0 });

    const { convergeAccountMutation } = await import('./accountMutationWorkflow.js');
    const result = await convergeAccountMutation({
      accountId: 3,
      refreshBalance: true,
      refreshModels: true,
      rebuildRoutes: true,
      continueOnError: true,
    });

    expect(result.refreshedBalance).toBe(false);
    expect(result).not.toHaveProperty('balanceWarning');
    expect(result.refreshedModels).toBe(true);
    expect(result.rebuiltRoutes).toBe(true);
    expect(refreshModelsForAccountMock).toHaveBeenCalledWith(3);
    expect(rebuildTokenRoutesFromAvailabilityMock).toHaveBeenCalledTimes(1);
  });

  it.each([
    ['请求超时', '超时'],
    ['无法连接官方余额接口，请检查网络和代理设置', '网络'],
    ['余额查询失败（业务码 42）', '业务码 42'],
    ['Kimi 余额查询失败或返回的余额字段无效', '余额数据无效'],
    ['此 Key 无权查看账户余额', '余额查询权限'],
    ['HTTP 503: example-private-response', 'HTTP 503'],
    ['example-private-response', '未知错误'],
  ])('初始化只返回受控的余额失败原因 %s，其他步骤照常执行', async (message, reason) => {
    refreshBalanceMock.mockRejectedValue(new Error(message));
    const model = { status: 'failed', accountId: 3, errorMessage: '模型获取失败（请求超时）' };
    refreshModelsForAccountMock.mockResolvedValue(model);
    rebuildTokenRoutesFromAvailabilityMock.mockResolvedValue({ createdRoutes: 1 });
    const { convergeAccountMutation } = await import('./accountMutationWorkflow.js');
    const result = await convergeAccountMutation({
      accountId: 3, initializing: true, refreshBalance: true, refreshModels: true, rebuildRoutes: true, continueOnError: true,
    });
    expect(result.balanceWarning).toContain('余额刷新失败');
    expect(result.balanceWarning).toContain(reason);
    expect(result.balanceWarning).not.toContain('example-private-response');
    expect(result.modelRefreshResult).toEqual(model);
    expect(result.rebuiltRoutes).toBe(true);
  });

  it.each([
    ['site_disabled', true, '连接已保存，站点已禁用，未刷新余额'],
    ['site_disabled', false, undefined],
    ['proxy_only', true, undefined],
    ['identity_changed', true, '连接已保存，余额未刷新。连接或站点设置已变更，请重新刷新'],
    ['identity_changed', false, undefined],
  ] as const)('跳过余额查询时保留原回执并按需提示（%s，初始化 %s）', async (reason, initializing, warning) => {
    const skipped = { skipped: true, reason, balance: 9, used: 1, quota: 10 };
    refreshBalanceMock.mockResolvedValue(skipped);
    const { convergeAccountMutation } = await import('./accountMutationWorkflow.js');
    const result = await convergeAccountMutation({ accountId: 4, refreshBalance: true, initializing });
    expect(result.balanceResult).toBe(skipped);
    expect(result.refreshedBalance).toBe(false);
    expect(result.balanceWarning).toBe(warning);
  });

  it('only marks refreshedModels when the refresh result explicitly says it refreshed', async () => {
    refreshModelsForAccountMock.mockResolvedValue({ accountId: 4, refreshed: false, status: 'skipped' });

    const { convergeAccountMutation } = await import('./accountMutationWorkflow.js');
    const result = await convergeAccountMutation({
      accountId: 4,
      refreshModels: true,
    });

    expect(result.modelRefreshResult).toEqual({ accountId: 4, refreshed: false, status: 'skipped' });
    expect(result.refreshedModels).toBe(false);
  });

  it('passes allowInactive to model refresh when recovery explicitly requests it', async () => {
    refreshModelsForAccountMock.mockResolvedValue({ accountId: 5, refreshed: true, status: 'success' });

    const { convergeAccountMutation } = await import('./accountMutationWorkflow.js');
    await convergeAccountMutation({
      accountId: 5,
      refreshModels: true,
      allowInactiveModelRefresh: true,
    });

    expect(refreshModelsForAccountMock).toHaveBeenCalledWith(5, { allowInactive: true });
  });

  it('refreshes model coverage in batches and maps failures', async () => {
    refreshModelsForAccountMock
      .mockResolvedValueOnce({ accountId: 1, refreshed: true, status: 'success' })
      .mockRejectedValueOnce(new Error('coverage failed'));
    rebuildTokenRoutesFromAvailabilityMock.mockResolvedValue({ createdRoutes: 2 });

    const { refreshAccountCoverageBatch } = await import('./accountMutationWorkflow.js');
    const result = await refreshAccountCoverageBatch({
      accountIds: [1, 2],
      batchSize: 1,
      mapFailure: (accountId, errorMessage) => ({ accountId, errorMessage }),
    });

    expect(result.refresh).toEqual([
      { accountId: 1, refreshed: true, status: 'success' },
      { accountId: 2, errorMessage: 'coverage failed' },
    ]);
    expect(result.rebuild).toEqual({
      success: true,
      result: { createdRoutes: 2 },
    });
  });

  it('rejects invalid batch sizes before starting the batch loop', async () => {
    const { refreshAccountCoverageBatch } = await import('./accountMutationWorkflow.js');

    await expect(refreshAccountCoverageBatch({
      accountIds: [1, 2],
      batchSize: 1.5,
      mapFailure: (accountId, errorMessage) => ({ accountId, errorMessage }),
    })).rejects.toThrow('batchSize must be a positive integer');

    expect(refreshModelsForAccountMock).not.toHaveBeenCalled();
  });

  it('exposes a best-effort route rebuild helper for controller callers', async () => {
    rebuildTokenRoutesFromAvailabilityMock.mockResolvedValueOnce({ createdRoutes: 1 });

    const { rebuildRoutesBestEffort } = await import('./accountMutationWorkflow.js');
    await expect(rebuildRoutesBestEffort()).resolves.toBe(true);

    rebuildTokenRoutesFromAvailabilityMock.mockRejectedValueOnce(new Error('rebuild failed'));
    await expect(rebuildRoutesBestEffort()).resolves.toBe(false);
  });
});
