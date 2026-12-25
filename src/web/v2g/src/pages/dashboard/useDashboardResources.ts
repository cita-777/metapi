import { useEffect, useReducer, useState } from 'react';
import { api } from '../../../../api';
import { useDomainResource } from '@/app/domainResources';
import { useOperationsAction } from '@/pages/operations/useOperations';
import { commandResult, commandWarnings, discoverMissingModels } from '../management/resourceQueries';
import { projectDashboard, type DashboardChannelScope } from './dashboardPresentation';

const POLL_INTERVAL_MS = 60_000;
/** 每分钟刷新一次，再留 10 秒给请求本身，免得正常刷新时状态来回跳。 */
const STALE_AFTER_MS = POLL_INTERVAL_MS + 10_000;

export function useDashboardResources(scope: DashboardChannelScope) {
  const resource = useDomainResource(
    ['usage', 'accounts', 'sites', 'models', 'routes', 'tokens', 'oauth'],
    async (signal) => {
      let loadedAt = 0;
      const [insights, accounts, sites, summary] = await Promise.all([
        // 评分来自这一项，从它读到时算起，不等其他几项。
        api.getRoutingInsights(scope, { signal }).then((value) => {
          loadedAt = Date.now();
          return value;
        }),
        api.getManagementAccounts(false, { signal }),
        api.getManagementSites({ signal }),
        api.getDashboardResourceSummary(scope, { signal }),
      ]);
      return { insights, accounts: accounts.accounts, sites, summary, loadedAt };
    },
    { resourceKey: scope, pollIntervalMs: POLL_INTERVAL_MS },
  );
  // 重新读取时 error 会先清空，所以记住刷新失败时留下的是哪份数据，换成新数据才算恢复。
  const [failedData, setFailedData] = useState<typeof resource.data>(null);
  if (resource.error && resource.data !== failedData) setFailedData(resource.data);
  // 页面隐藏时不刷新，请求也可能迟迟没有结果，到时间就算过期，读到新数据才恢复。
  const loadedAt = resource.data?.loadedAt;
  const [, recheck] = useReducer((count: number) => count + 1, 0);
  useEffect(() => {
    if (loadedAt === undefined) return;
    const timer = setTimeout(recheck, Math.max(0, loadedAt + STALE_AFTER_MS - Date.now()) + 50);
    return () => clearTimeout(timer);
  }, [loadedAt]);
  const stale = resource.data !== null
    && (resource.data === failedData || Date.now() - resource.data.loadedAt >= STALE_AFTER_MS);
  const action = useOperationsAction();
  const [siteSpeeds, setSiteSpeeds] = useState<Record<number, number | null>>({});
  const toggleAccounts = (ids: number[], enabled: boolean) =>
    action.run(
      async (options) => {
        const result = commandResult(
          await api.batchUpdateAccounts({ ids, action: enabled ? 'enable' : 'disable' }, options),
        );
        if (!enabled) return result;
        const accounts = resource.data?.accounts.filter((account) => ids.includes(account.id)) ?? [];
        const warnings = commandWarnings(await discoverMissingModels(accounts, options));
        return warnings.length === 0
          ? result
          : { ...result, success: false, message: `连接已启用，但有的没有读到模型：${warnings.join('；')}` };
      },
      ['accounts', 'models', 'routes', 'oauth'],
      enabled ? '连接已启用' : '连接已停用',
    );
  const checkinAccounts = (ids: number[]) =>
    action.run(
      (options) => api.triggerCheckinBatch(ids, options),
      ['checkin', 'accounts'],
      '签到已完成',
    );
  const probeSites = (ids: number[]) =>
    action.run(
      async (options) => {
        const view = resource.data ? projectDashboard(resource.data) : null;
        const results = await Promise.allSettled(
          ids.map(async (id) => {
            const accountId = view?.scopedConnections.find(
              (account) => account.siteId === id && account.status === 'ok',
            )?.accountId;
            if (!accountId) throw new Error(`站点 #${id} 没有当前渠道的可用账号`);
            const result: {
              success: boolean;
              details: Array<{ status: string; latencyMs: number | null; reason?: string }>;
            } = await api.probeSiteNow(id, { scope: 'single', accountId }, options);
            const sample = result.details.find(
              (entry) => entry.status === 'supported' && entry.latencyMs !== null,
            );
            if (!options.signal?.aborted)
              setSiteSpeeds((current) => ({ ...current, [id]: sample?.latencyMs ?? null }));
            if (!sample)
              throw new Error(
                `站点 #${id}: ${result.details.map((entry) => entry.reason ?? entry.status).join('；')}`,
              );
            return id;
          }),
        );
        const failedItems = results.flatMap((result, index) =>
          result.status === 'rejected'
            ? [
                {
                  id: ids[index],
                  message: result.reason instanceof Error ? result.reason.message : '探测失败',
                },
              ]
            : [],
        );
        return {
          success: !failedItems.length,
          failedItems,
          message: failedItems.length
            ? `${results.length - failedItems.length} 个站点完成；${failedItems.map((item) => item.message).join('；')}`
            : `${results.length} 个站点已完成真实模型探测`,
        };
      },
      ['sites', 'accounts', 'models', 'routes'],
      '站点探测已完成',
    );
  return { resource, stale, action, siteSpeeds, toggleAccounts, checkinAccounts, probeSites };
}
