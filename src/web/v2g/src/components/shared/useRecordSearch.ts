import type { GlobalSearchResult } from '../../../../../shared/adminDataContract.js';
import { getAuthSession, isCurrentAuthSession, subscribeAuthSession } from '../../../../authSession';
import { useEffect, useRef, useState, useSyncExternalStore } from 'react';
import { api, ApiError } from '../../../../api';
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

interface RouteOption {
  id: number;
  modelPattern: string;
  displayName: string | null;
}

const MAX_ROUTES = 4;
const DELAY = 200;

function toRecords(found: GlobalSearchResult, routes: readonly RouteOption[]): FoundRecord[] {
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

/** 按输入搜索站点、连接、模型、路由、令牌和日志。搜索失败时提示原因，页面跳转照常可用。 */
export function useRecordSearch(query: string): { items: FoundRecord[]; searching: boolean; error?: string } {
  const session = useSyncExternalStore(subscribeAuthSession, getAuthSession, getAuthSession);
  const text = query.trim();
  const [found, setFound] = useState<{ text: string; items: FoundRecord[]; generation: number; error?: string }>({ text: '', items: [], generation: session.generation });
  // 路由没有搜索接口，打开后第一次搜索时读一份列表。
  const routes = useRef<{ generation: number; data: Promise<RouteOption[]> } | null>(null);
  useEffect(() => {
    if (!text) {
      routes.current = null;
      setFound({ text: '', items: [], generation: session.generation });
      return;
    }
    const controller = new AbortController();
    const timer = setTimeout(() => {
      const needle = text.toLowerCase();
      if (!isCurrentAuthSession(session)) return;
      if (routes.current?.generation !== session.generation) {
        routes.current = { generation: session.generation, data: api.routes.choices({ signal: session.signal }).catch(() => []) };
      }
      const search: Promise<GlobalSearchResult> = api.search(text, { signal: controller.signal });
      Promise.all([search, routes.current.data])
        .then(([result, options]) =>
          toRecords(
            result,
            options
              .filter((route) => `${route.displayName ?? ''} ${route.modelPattern}`.toLowerCase().includes(needle))
              .slice(0, MAX_ROUTES),
          ),
        )
        .then(items => {
          if (!controller.signal.aborted && isCurrentAuthSession(session)) setFound({ text, items, generation: session.generation });
        }, (cause: unknown) => {
          if (controller.signal.aborted || !isCurrentAuthSession(session)) return;
          const error = cause instanceof ApiError && cause.status === 503 ? '搜索繁忙，请稍后重试' : '无法搜索记录，请稍后重试';
          setFound({ text, items: [], generation: session.generation, error });
        });
    }, DELAY);
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [text, session]);
  // 换了词就不再显示上一个词的结果，免得这时按回车打开错的一条。
  const current = found.text === text && found.generation === session.generation;
  return { items: current ? found.items : [], searching: !current, error: current ? found.error : undefined };
}
