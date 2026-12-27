import type { InsightLogQuery } from '../../../../api';
import { readId, useDrawerAddress, useFilters, type FilterValues } from '@/components/shared/address';
import { readDateTime } from '@/components/shared/DateTimeRange';
import { useFeedState } from '@/components/shared/Feed';

export const LOG_VIEWS = [
  { id: 'all', label: '全部' },
  { id: 'success', label: '成功' },
  { id: 'failed', label: '失败' },
  { id: 'retried', label: '换过通道' },
  { id: 'stopped', label: '客户端断开' },
] as const;
export type LogView = (typeof LOG_VIEWS)[number]['id'];

/** 筛选条件在地址里的名称。 */
const FILTERS = {
  status: LOG_VIEWS.map((view) => view.id),
  accountId: readId,
  siteId: readId,
  access: [null, 'account', 'oauth', 'unknown'] as const,
  keyId: readId,
  client: (text: string) => text.trim().slice(0, 64) || null,
  from: readDateTime,
  to: readDateTime,
};
export type LogFilters = FilterValues<typeof FILTERS>;

/** 图表和结果徽章共用日志页的筛选参数。时间范围保留绝对时刻，避免回拨时两个本地整点重合。 */
export function logsPath({ status, access, keyId, range }: {
  status?: LogView;
  access?: LogFilters['access'] | 'all';
  keyId?: number;
  range?: { start: number; end: number };
}): string {
  const params = new URLSearchParams();
  if (status && status !== 'all') params.set('status', status);
  if (keyId) params.set('keyId', String(keyId));
  if (range) {
    params.set('from', new Date(range.start).toISOString());
    params.set('to', new Date(range.end).toISOString());
  }
  if (access && access !== 'all') params.set('access', access);
  return params.size ? `/logs?${params}` : '/logs';
}

/** 手动输入的本地时间和图表传来的绝对时刻都直接转成 UTC，不经过显示用的分钟值。 */
export function logQuery(filters: LogFilters): InsightLogQuery {
  const { status, accountId, siteId, access, keyId, client, from, to } = filters;
  return {
    ...(status === 'stopped' ? { terminationReason: 'client_abort' } : { status }),
    ...(accountId ? { accountId: Number(accountId) } : {}),
    ...(siteId ? { siteId: Number(siteId) } : {}),
    ...(access ? { accessType: access } : {}),
    ...(keyId ? { downstreamApiKeyId: Number(keyId) } : {}),
    ...(client ? { clientFamily: client } : {}),
    ...(from ? { from: new Date(from).toISOString() } : {}),
    ...(to ? { to: new Date(to).toISOString() } : {}),
  };
}

/** 使用日志的筛选条件和打开的详情都在地址里：刷新、分享和从别的页面跳来时保持不变。 */
export function useLogFilters() {
  const feed = useFeedState();
  const filters = useFilters(FILTERS);
  const { params, isOpen, open, close } = useDrawerAddress(['detail']);
  return {
    feed,
    filters,
    /** 打开的那条日志。 */
    detail: isOpen ? readId(params.get('detail') ?? '') : null,
    openDetail: (id: number) => open({ detail: id }),
    closeDetail: () => close(),
  };
}
