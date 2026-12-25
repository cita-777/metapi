import { NAVIGATION } from '@/components/shared/navigation';

// 连接已并入站点页，旧地址由下面的 legacyConnectionTarget 转换。
const allowedPaths = new Set([...NAVIGATION.map((item) => item.path), '/accounts']);

/** 只兼容已公开的站内 hash 路由；OAuth fragment 与外部地址保持原状。 */
export function legacyRouteTarget(hash: string): string | null {
  if (!hash.startsWith('#/') || hash.startsWith('#//') || hash.includes('\\'))
    return null;
  const target = hash.slice(1);
  const path = target.split(/[?#]/, 1)[0];
  return path && allowedPaths.has(path) ? target : null;
}

export function normalizeLegacyRoute(): void {
  const target = legacyRouteTarget(window.location.hash);
  if (target && window.location.pathname === '/')
    window.history.replaceState(window.history.state, '', target);
}

/** /accounts 的旧链接：令牌分段去账号令牌页，其余去站点页，并换成那一页的参数名。 */
export function legacyConnectionTarget(params: URLSearchParams): string {
  const account = params.get('edit') ?? params.get('focusAccountId');
  const target = new URLSearchParams();
  const copy = (name: string, value: string | null) => {
    if (value) target.set(name, value);
  };
  if (params.get('segment') === 'tokens') {
    copy('create', params.get('create'));
    copy('edit', params.get('edit'));
    copy('accountId', params.get('accountId') ?? params.get('focusAccountId'));
    copy('focusTokenId', params.get('focusTokenId'));
    copy('q', params.get('q'));
    return `/tokens?${target}`;
  }
  if (params.has('create')) copy('connect', params.get('siteId') ?? 'any');
  else {
    copy('connection', account);
    // 旧列表可以只看一个站点的连接。
    copy('siteId', params.get('siteId'));
  }
  copy('q', params.get('q'));
  return `/sites?${target}`;
}
