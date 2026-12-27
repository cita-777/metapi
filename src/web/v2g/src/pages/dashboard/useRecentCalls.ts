import { useRef, useState } from 'react';
import { useDomainResource } from '@/app/domainResources';
import { api, type InsightLog } from '../../../../api';
import { parseServerUtcDateTime } from '../../../../domain/displayFormat';
import { settleAttempts } from '../proxy-logs/attempts';
import type { DashboardChannelScope } from './dashboardPresentation';

/** 总机上最多几根线。服务器一次也只给这么多。 */
const RECENT = 100;

interface RecentCalls {
  scope: DashboardChannelScope;
  /** 新的在前。失败后换到别的通道的，结果是 retried。 */
  logs: readonly InsightLog[];
}

/** 最近的请求，每 15 秒更新。第一次之后只读手里最旧一条以来的，服务器不用每次统计全部日志。 */
export function useRecentCalls(scope: DashboardChannelScope) {
  const held = useRef<{ scope: DashboardChannelScope; since: string } | null>(null);
  const { data, error, reload } = useDomainResource(
    ['usage'],
    async (signal): Promise<RecentCalls> => {
      const { items } = await api.getInsightLogs(
        {
          limit: RECENT,
          offset: 0,
          accessType: scope === 'all' ? undefined : scope,
          from: held.current?.scope === scope ? held.current.since : undefined,
        },
        { signal },
      );
      const oldest = parseServerUtcDateTime(items.at(-1)?.createdAt);
      held.current = oldest ? { scope, since: oldest.toISOString() } : null;
      return { scope, logs: settleAttempts(items).logs };
    },
    { resourceKey: scope, pollIntervalMs: 15_000 },
  );
  // 切换渠道时先留着原来的，读到新的再换，面板不会闪成空白。
  const [shown, setShown] = useState(data);
  if (data && data !== shown) setShown(data);
  return { calls: data ?? shown, error, reload };
}
