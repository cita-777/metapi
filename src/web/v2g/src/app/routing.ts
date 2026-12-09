import { NAVIGATION } from '@/components/shared/navigation';

const allowedPaths = new Set(NAVIGATION.map((item) => item.path));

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
