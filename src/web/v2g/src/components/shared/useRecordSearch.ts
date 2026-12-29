import { useEffect, useRef, useState } from 'react';
import { api } from '../../../../api';
import { formatDateTimeMinuteLocal } from '../../../../domain/displayFormat';

export interface FoundRecord {
  label: string;
  kind: string;
  note?: string;
  /** 签到记录：没有签到成功，说明是失败原因。 */
  failed?: boolean;
  /** 打开这条记录的地址。 */
  path: string;
}

/** 搜索接口返回整行数据，这里只列出界面用到的字段。 */
interface SearchResponse {
  sites: { id: number; name: string; url: string }[];
  accounts: { id: number; username: string | null; displayName?: string | null; isOauth: boolean; site: { name: string } }[];
  accountTokens: { id: number; name: string; site: { name: string } }[];
  models: { name: string; siteCount: number }[];
  proxyLogs: { id: number; modelRequested: string | null; createdAt: string | null }[];
  checkinLogs: { id: number; status: string; message: string | null; account: { username: string | null } }[];
}

interface RouteOption {
  id: number;
  modelPattern: string;
  displayName: string | null;
}

const MAX_ROUTES = 4;
const DELAY = 200;

function toRecords(found: SearchResponse, routes: readonly RouteOption[]): FoundRecord[] {
  return [
    ...found.sites.map((site) => ({ label: site.name, kind: '站点', path: `/sites?siteId=${site.id}` })),
    ...found.accounts.map((account) => ({
      label: account.displayName || account.username || `#${account.id}`,
      note: account.site.name,
      kind: account.isOauth ? '订阅账号' : '连接',
      path: account.isOauth ? `/oauth?edit=${account.id}` : `/sites?connection=${account.id}`,
    })),
    ...found.models.map((model) => ({
      label: model.name,
      kind: '模型',
      path: `/models?inspect=${encodeURIComponent(model.name)}`,
    })),
    ...routes.map((route) => ({
      label: route.displayName || route.modelPattern,
      kind: '路由',
      path: `/routes?edit=${route.id}`,
    })),
    ...found.accountTokens.map((token) => ({
      label: token.name,
      note: token.site.name,
      kind: '令牌',
      path: `/tokens?focusTokenId=${token.id}`,
    })),
    ...found.proxyLogs.map((log) => ({
      label: log.modelRequested || `#${log.id}`,
      note: log.createdAt ? formatDateTimeMinuteLocal(log.createdAt).slice(5) : undefined,
      kind: '使用日志',
      path: `/logs?detail=${log.id}`,
    })),
    // 签到页没有单条记录的地址，同一个账号的多条结果只列一次。
    ...found.checkinLogs.slice(0, 1).map((log) => ({
      label: log.message || '签到',
      note: log.account.username ?? undefined,
      kind: '签到记录',
      failed: log.status !== 'success',
      path: '/checkin',
    })),
  ];
}

/** 按输入搜索站点、连接、模型、路由、令牌和日志。搜索失败时只是没有这些结果，页面跳转照常可用。 */
export function useRecordSearch(query: string): { items: FoundRecord[]; searching: boolean } {
  const text = query.trim();
  const [found, setFound] = useState<{ text: string; items: FoundRecord[] }>({ text: '', items: [] });
  // 路由没有搜索接口，打开后第一次搜索时读一份列表。
  const routes = useRef<Promise<RouteOption[]> | null>(null);
  useEffect(() => {
    if (!text) {
      routes.current = null;
      setFound({ text: '', items: [] });
      return;
    }
    const controller = new AbortController();
    const timer = setTimeout(() => {
      const needle = text.toLowerCase();
      routes.current ??= api.routes.choices().catch(() => []);
      const search: Promise<SearchResponse> = api.search(text, { signal: controller.signal });
      Promise.all([search, routes.current])
        .then(([result, options]) =>
          toRecords(
            result,
            options
              .filter((route) => `${route.displayName ?? ''} ${route.modelPattern}`.toLowerCase().includes(needle))
              .slice(0, MAX_ROUTES),
          ),
        )
        .catch(() => [])
        .then((items) => {
          if (!controller.signal.aborted) setFound({ text, items });
        });
    }, DELAY);
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [text]);
  // 换了词就不再显示上一个词的结果，免得这时按回车打开错的一条。
  return { items: found.text === text ? found.items : [], searching: found.text !== text };
}
