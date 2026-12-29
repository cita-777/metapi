import { getAuthSession } from '../../../../authSession';
import { useEffect, useMemo, useReducer, useState } from 'react';
import { api, readAccounts } from '../../../../api';
import { useDomainResource } from '@/app/domainResources';
import type { ManagementAccount } from '../management/resourceQueries';
import { useConnectionSwitches } from '../management/useConnectionSwitches';
import type { DashboardChannelScope } from './dashboardPresentation';

const POLL_INTERVAL_MS = 60_000;
/** 每分钟刷新一次，再留 10 秒给请求本身，免得正常刷新时状态来回跳。 */
const STALE_AFTER_MS = POLL_INTERVAL_MS + 10_000;
const NO_ACCOUNTS: ManagementAccount[] = [];

/** `view` 是正在看的渠道和列表，换了以后刚拨过的连接才重新归位。 */
export function useDashboardResources(scope: DashboardChannelScope, view: string) {
  const { generation } = getAuthSession();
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
        readAccounts(false, { signal }),
        api.listSites({ signal }),
        api.getDashboardResourceSummary(scope, { signal }),
      ]);
      return { generation, scope, insights, accounts: accounts.accounts, sites, summary, loadedAt };
    },
    { resourceKey: scope, pollIntervalMs: POLL_INTERVAL_MS },
  );
  // 换渠道时先留着上一个渠道的内容，读到新的再换，页面不会整个消失；没有读到就不留。
  const [held, setHeld] = useState(resource.data);
  if (resource.data ? resource.data !== held : resource.error && held) setHeld(resource.data);
  const read = resource.data ?? (!resource.error && held?.generation === generation ? held : null);
  // 重新读取时 error 会先清空，所以记住刷新失败时留下的是哪份数据，换成新数据才算恢复。
  const [failedData, setFailedData] = useState<typeof read>(null);
  if (resource.error && resource.data !== failedData) setFailedData(resource.data);
  // 页面隐藏时不刷新，请求也可能迟迟没有结果，到时间就算过期，读到新数据才恢复。
  const loadedAt = read?.loadedAt;
  const [, recheck] = useReducer((count: number) => count + 1, 0);
  useEffect(() => {
    if (loadedAt === undefined) return;
    const timer = setTimeout(recheck, Math.max(0, loadedAt + STALE_AFTER_MS - Date.now()) + 50);
    return () => clearTimeout(timer);
  }, [loadedAt]);
  const stale = read !== null && (read === failedData || Date.now() - read.loadedAt >= STALE_AFTER_MS);

  const power = useConnectionSwitches(read?.accounts ?? NO_ACCOUNTS, { view });
  const { rows } = power;
  return {
    /** 套上开关结果的数据，灯、数量和评分都跟着变。 */
    data: useMemo(() => read && { ...read, accounts: rows }, [read, rows]),
    error: resource.error,
    reload: resource.reload,
    /** 正在换成另一个渠道，显示的还是上一个渠道。 */
    switching: read !== null && read.scope !== scope,
    /** 数据已经过期或上次刷新失败，还没有读到新数据。 */
    stale,
    power,
  };
}
