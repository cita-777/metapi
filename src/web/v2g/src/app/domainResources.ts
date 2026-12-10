import { useEffect, useRef, useSyncExternalStore } from 'react';
import {
  getAuthSession,
  isCurrentAuthSession,
  subscribeAuthSession,
  type AuthSession,
} from '../../../authSession';
import {
  useAsyncResource,
  type AsyncLoader,
  type AsyncResource,
  type UseAsyncResourceOptions,
} from '../../../components/useAsyncResource';

export const DOMAIN_IDS = [
  'sites',
  'accounts',
  'tokens',
  'routes',
  'models',
  'usage',
  'settings',
  'oauth',
  'downstreamKeys',
  'checkin',
  'announcements',
  'events',
  'monitors',
  'tasks',
] as const;
export type DomainId = (typeof DOMAIN_IDS)[number];

type InvalidationListener = {
  domains: ReadonlySet<DomainId>;
  onInvalidate: () => void;
};
const listeners = new Set<InvalidationListener>();

/** 仅发送变更通知，不缓存业务实体。调用方在权威提交或后台任务终态后调用。 */
export function invalidateDomains(
  domains: readonly DomainId[],
  session: AuthSession = getAuthSession(),
): void {
  if (!session.token || !isCurrentAuthSession(session)) return;
  for (const listener of [...listeners]) {
    if (domains.some((domain) => listener.domains.has(domain)))
      listener.onInvalidate();
  }
}

export function subscribeDomains(
  domains: readonly DomainId[],
  onInvalidate: () => void,
): () => void {
  const listener = { domains: new Set(domains), onInvalidate };
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export type DomainResourceOptions<T> = Omit<
  UseAsyncResourceOptions<T>,
  'initialData' | 'autoLoad'
> & {
  /** URL、筛选、分页或资源 ID 变化时传入新的稳定 key。 */
  resourceKey?: string | number;
  pollIntervalMs?: number;
};

/** 页面拥有资源值；本 hook 只处理会话、请求、失效通知与可见性生命周期。 */
export function useDomainResource<T>(
  domains: readonly DomainId[],
  loader: AsyncLoader<T>,
  options: DomainResourceOptions<T> = {},
): AsyncResource<T> {
  const { enabled = true, resourceKey = '', pollIntervalMs, onError } = options;
  const session = useSyncExternalStore(
    subscribeAuthSession,
    getAuthSession,
    getAuthSession,
  );
  const identity = `${session.generation}:${resourceKey}`;
  const loadedIdentity = useRef<string | null>(null);
  const lastLoadedAt = useRef<number | null>(null);
  const resource = useAsyncResource(
    async (signal, context) => {
      const data = await loader(signal, context);
      // 统一记录成功加载，涵盖首次加载、失效通知及页面手动 reload。
      if (!signal.aborted) lastLoadedAt.current = Date.now();
      return data;
    },
    {
      enabled: enabled && !!session.token,
      autoLoad: false,
      onError,
    },
  );
  const { reload, reset, cancel } = resource;
  // sort/join 避免每次 render 创建的领域数组重启订阅。
  const domainsKey = [...new Set(domains)].sort().join(',');

  useEffect(() => {
    loadedIdentity.current = identity;
    lastLoadedAt.current = null;
    reset();
    if (!enabled || !session.token) return;
    let scheduled = true;
    queueMicrotask(() => {
      if (scheduled) void reload();
    });
    return () => {
      scheduled = false;
      cancel();
    };
  }, [identity, enabled, session.token, reload, reset, cancel]);

  useEffect(() => {
    if (!enabled || !session.token) return;
    const subscribed = domainsKey ? (domainsKey.split(',') as DomainId[]) : [];
    return subscribeDomains(subscribed, () => {
      void reload({ silent: true });
    });
  }, [domainsKey, enabled, session.generation, session.token, reload]);

  useEffect(() => {
    if (!enabled || !session.token || !pollIntervalMs || pollIntervalMs <= 0)
      return;
    const refresh = () => {
      if (
        typeof document === 'undefined' ||
        document.visibilityState !== 'hidden'
      ) {
        void reload({ silent: true, dedupe: true });
      }
    };
    const refreshIfStale = () => {
      if (
        lastLoadedAt.current === null ||
        Date.now() - lastLoadedAt.current >= pollIntervalMs
      ) refresh();
    };
    const timer = setInterval(refresh, pollIntervalMs);
    if (typeof document !== 'undefined')
      document.addEventListener('visibilitychange', refreshIfStale);
    return () => {
      clearInterval(timer);
      if (typeof document !== 'undefined')
        document.removeEventListener('visibilitychange', refreshIfStale);
    };
  }, [enabled, session.generation, session.token, pollIntervalMs, reload]);

  // effect 清理之前的首次 render 也不能短暂显示旧身份或旧 URL 的数据。
  if (!session.token || loadedIdentity.current !== identity || !enabled) {
    return {
      ...resource,
      data: null,
      error: null,
      errorKind: 'none',
      status: session.token && enabled ? 'loading' : 'idle',
      loading: !!session.token && enabled,
      refreshing: false,
    };
  }
  return resource;
}
