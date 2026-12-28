import { useEffect, useLayoutEffect, useRef } from 'react';
import { useLocation, useNavigationType } from 'react-router-dom';
import { isDrawer } from '@/components/shared/address';

/** 每条历史离开时滚到了哪里。只在这次打开期间有用，不保存。 */
const places = new Map<string, number>();
/** 等数据读出来的最长时间，超过就不再跳。 */
const PATIENCE = 3000;
const TOUCHED = ['wheel', 'touchstart', 'pointerdown', 'keydown'] as const;

/** 数据陆续读出来，页面够高了才滚得过去。用户自己动了就停手。 */
function settle(top: number): () => void {
  const go = () => window.scrollTo({ top, behavior: 'instant' });
  const growing = new ResizeObserver(go);
  const stop = () => {
    clearTimeout(timer);
    growing.disconnect();
    for (const type of TOUCHED) window.removeEventListener(type, stop);
  };
  const timer = setTimeout(stop, PATIENCE);
  for (const type of TOUCHED) window.addEventListener(type, stop, { passive: true });
  growing.observe(document.documentElement);
  go();
  return stop;
}

/** 后退和前进回到离开时的位置，打开新页面从顶部开始。同一页里改筛选、开关抽屉时不动。 */
export function useScrollPlace(): void {
  const location = useLocation();
  const type = useNavigationType();
  const shown = useRef(location);

  useEffect(() => {
    // 浏览器自己恢复时数据还没读出来，页面不够高。刷新和从别的网站回来仍然交给它。
    const own = () => {
      window.history.scrollRestoration = 'manual';
    };
    const handBack = () => {
      window.history.scrollRestoration = 'auto';
    };
    const save = () => void places.set(shown.current.key, window.scrollY);
    own();
    window.addEventListener('pageshow', own);
    window.addEventListener('pagehide', handBack);
    window.addEventListener('scroll', save, { passive: true });
    return () => {
      handBack();
      window.removeEventListener('pageshow', own);
      window.removeEventListener('pagehide', handBack);
      window.removeEventListener('scroll', save);
    };
  }, []);

  useLayoutEffect(() => {
    const from = shown.current;
    if (from === location) return;
    shown.current = location;
    if (
      from.pathname === location.pathname &&
      (type === 'REPLACE' || isDrawer(from.state) || isDrawer(location.state))
    ) {
      places.set(location.key, window.scrollY);
      return;
    }
    return settle(type === 'POP' ? (places.get(location.key) ?? 0) : 0);
  }, [location, type]);
}
