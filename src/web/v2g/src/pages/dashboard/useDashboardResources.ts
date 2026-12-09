import { useState } from 'react';
import { api } from '../../../../api';
import { useDomainResource } from '@/app/domainResources';
import { useOperationsAction } from '@/pages/operations/useOperations';
import { projectDashboard, type DashboardChannelScope } from './dashboardPresentation';

export function useDashboardResources(scope: DashboardChannelScope) {
  const resource = useDomainResource(
    ['usage', 'accounts', 'sites', 'models', 'routes', 'tokens', 'oauth'],
    async (signal) => {
      const [insights, accounts, sites, summary] = await Promise.all([
        api.getRoutingInsights(scope, { signal }),
        api.getManagementAccounts(false, { signal }),
        api.getManagementSites({ signal }),
        api.getDashboardResourceSummary(scope, { signal }),
      ]);
      return { insights, accounts: accounts.accounts, sites, summary };

    },
    { resourceKey: scope, pollIntervalMs: 60_000 },
  );
  const action = useOperationsAction();
  const [siteSpeeds, setSiteSpeeds] = useState<Record<number, number | null>>({});
  const toggleAccounts = (ids: number[], enabled: boolean) =>
    action.run(
      (options) =>
        api.batchUpdateAccounts({ ids, action: enabled ? 'enable' : 'disable' }, options),
      ['accounts', 'models', 'routes', 'oauth'],
      '连接状态已更新',
    );
  const checkinAccounts = (ids: number[]) =>
    action.run(
      (options) => api.triggerCheckinBatch(ids, options),
      ['checkin', 'accounts'],
      '所选连接签到已完成',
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
  return { resource, action, siteSpeeds, toggleAccounts, checkinAccounts, probeSites };
}
