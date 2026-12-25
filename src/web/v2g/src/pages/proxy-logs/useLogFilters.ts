import { useEffect, useRef } from 'react';
import { useSearchParams } from 'react-router-dom';
import type { InsightLogQuery } from '../../../../api';
import { normalizeLocalDateInput } from '@/components/shared/DateTimeRange';
import { useFeedState } from '@/components/shared/Feed';

export const LOG_VIEWS = [
  { id: 'all', label: '全部' },
  { id: 'success', label: '成功' },
  { id: 'failed', label: '失败' },
  { id: 'retried', label: '换过通道' },
  { id: 'stopped', label: '客户端断开' },
] as const;
export type LogView = (typeof LOG_VIEWS)[number]['id'];

const ACCESS_TYPES = ['account', 'oauth', 'unknown'] as const;

/** 筛选条件在地址里的名称，值为空时不写。 */
const FILTERS = ['status', 'accountId', 'siteId', 'access', 'keyId', 'client', 'from', 'to'] as const;
type FilterName = (typeof FILTERS)[number];
type Patch = Partial<Record<FilterName | 'q' | 'detail', string | null>>;

/** 地址可以手改，不是正整数的 ID 当作没有。 */
function readId(value: string | null): string | null {
  return value && /^[1-9]\d{0,14}$/.test(value) ? value : null;
}

function readTime(value: string | null): string {
  return normalizeLocalDateInput(value ?? '', 'datetime') || '';
}

/** 地址里的条件，格式不对的忽略。 */
export function readLogFilters(params: URLSearchParams) {
  return {
    status: LOG_VIEWS.find((view) => view.id === params.get('status'))?.id ?? 'all',
    accountId: readId(params.get('accountId')),
    siteId: readId(params.get('siteId')),
    access: ACCESS_TYPES.find((type) => type === params.get('access')) ?? null,
    keyId: readId(params.get('keyId')),
    client: params.get('client')?.trim().slice(0, 64) || null,
    from: readTime(params.get('from')),
    to: readTime(params.get('to')),
    detail: readId(params.get('detail')),
  };
}
export type LogFilters = ReturnType<typeof readLogFilters>;

/** 换成服务器的查询条件。地址里是本地时间，发出去的是 UTC。 */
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

/** 使用日志的筛选条件都在地址里：刷新、分享和从别的页面跳来时保持不变。 */
export function useLogFilters() {
  const [params, setParams] = useSearchParams();
  const feed = useFeedState({ query: params.get('q') ?? '' });
  const { setQuery, setPage } = feed;
  // 一次操作可能连着改几个条件，后一次要接着前一次的结果改，不能用渲染时的旧地址。
  const latest = useRef(params);
  useEffect(() => {
    latest.current = params;
  }, [params]);

  const patch = (change: Patch) => {
    const next = new URLSearchParams(latest.current);
    for (const [name, value] of Object.entries(change)) {
      if (value) next.set(name, value);
      else next.delete(name);
    }
    latest.current = next;
    setParams(next, { replace: true });
  };

  // 从别处跳到带其他搜索词的地址时，搜索框跟着变。
  const typed = useRef(feed.query);
  const linked = params.get('q') ?? '';
  useEffect(() => {
    if (linked === (latest.current.get('q') ?? '') && linked !== typed.current) {
      typed.current = linked;
      setQuery(linked);
    }
  }, [linked, setQuery]);

  const filters = readLogFilters(params);
  return {
    filters,
    feed: {
      ...feed,
      setQuery: (value: string) => {
        typed.current = value;
        setQuery(value);
        patch({ q: value });
      },
    },
    narrowed: FILTERS.some((name) => filters[name] && filters[name] !== 'all'),
    /** 改筛选条件，同时回到第一页。 */
    set: (change: Partial<Record<FilterName, string | null>>) => {
      setPage(1);
      patch(change);
    },
    clear: () => {
      setPage(1);
      patch(Object.fromEntries(FILTERS.map((name) => [name, null])));
    },
    openDetail: (id: number | null) => patch({ detail: id === null ? null : String(id) }),
  };
}
