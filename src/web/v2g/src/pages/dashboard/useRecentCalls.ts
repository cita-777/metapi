import { getAuthSession } from '../../../../authSession';
import { useRef, useState } from 'react';
import { useDomainResource } from '@/app/domainResources';
import { api, type InsightLog } from '../../../../api';
import { parseServerUtcDateTime } from '../../../../domain/displayFormat';
import type { DashboardChannelScope } from './dashboardPresentation';

/** 总机上最多几根线。服务器一次也只给这么多。 */
const RECENT = 100;

interface RecentCalls {
  generation: number;
  scope: DashboardChannelScope;
  /** 新的在前。保留服务端的状态，和日志页的筛选一致。 */
  logs: readonly InsightLog[];
}

/** 最近的请求，每 15 秒更新。第一次之后只读手里最旧一条以来的，服务器不用每次统计全部日志。 */
export function useRecentCalls(scope: DashboardChannelScope) {
  const held = useRef<{ generation: number; scope: DashboardChannelScope; since: string } | null>(null);
  const { generation } = getAuthSession();
  const resource = useDomainResource(
    ['usage'],
    async (signal): Promise<RecentCalls> => {
      const { items } = await api.getInsightLogs(
        {
          limit: RECENT,
          offset: 0,
          accessType: scope === 'all' ? undefined : scope,
          from: held.current?.generation === generation && held.current.scope === scope ? held.current.since : undefined,
        },
        { signal },
      );
      const oldest = parseServerUtcDateTime(items.at(-1)?.createdAt);
      if (!signal.aborted) held.current = oldest ? { generation, scope, since: oldest.toISOString() } : null;
      return { generation, scope, logs: items };
    },
    { resourceKey: scope, pollIntervalMs: 15_000 },
  );
  // 旧渠道只在切换期间供总机显示。读取失败后清掉，重试时也不再显示。
  const { data, error } = resource;
  const [shown, setShown] = useState(data);
  if ((data || error) && data !== shown) setShown(data);
  return { ...resource, calls: data ?? (!error && shown?.generation === generation ? shown : null) };
}
