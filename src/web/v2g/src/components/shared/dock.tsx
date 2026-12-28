import { createContext, useCallback, useContext, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { useLocation } from 'react-router-dom';
import { useIsMobile } from '../../../../components/useIsMobile.js';
import { useSidebar } from '@/components/ui/sidebar';
import { cn } from '@/lib/utils';
import { openRecord, recordRow, useRecordKeys } from './records';

/** 导航展开和收起时的宽度。 */
export const NAV_WIDTH = { open: '15rem', rail: '4rem' };

/** 除去导航至少要剩下 1000px，两边才都摆得开。再窄就和手机上一样，抽屉盖在页面上。 */
const ROOM = { open: 1240, rail: 1064 };

interface Dock {
  /** 面板的宽度，放不下时为 null。 */
  width: string | null;
  /** 面板占着旁边的位置，返回的函数把位置让出来。 */
  hold: (path: string) => () => void;
}
/** 面板先动身，页面再跟过来。这一小会儿里又开了一个，页面就不用来回挪。 */
const GIVE_BACK = 70;
const DockContext = createContext<Dock | null>(null);

/**
 * 宽屏上，详情停在列表旁边，不盖住列表。面板开着时页面从右边让出它的位置，关上再还回来。
 */
export function DockProvider({ children }: { children: ReactNode }) {
  const { open } = useSidebar();
  const narrow = useIsMobile((open ? ROOM.open : ROOM.rail) - 1);
  const { pathname } = useLocation();
  const [held, setHeld] = useState({ count: 0, path: '' });
  const hold = useCallback((path: string) => {
    setHeld(({ count }) => ({ count: count + 1, path }));
    return () => void setTimeout(() => setHeld((prev) => ({ ...prev, count: prev.count - 1 })), GIVE_BACK);
  }, []);
  const width = narrow ? null : `clamp(27.5rem, calc((100vw - ${open ? NAV_WIDTH.open : NAV_WIDTH.rail}) * 0.4), 36rem)`;
  const dock = useMemo<Dock>(() => ({ width, hold }), [width, hold]);
  // 去了别的页面，那里没有面板，马上就是整页宽。
  const room = width !== null && held.count > 0 && held.path === pathname;
  const page = useRef<HTMLDivElement>(null);
  useKeptInView(room, page);
  useRecordKeys();
  return (
    <DockContext value={dock}>
      <div
        ref={page}
        data-docked={room || undefined}
        className={cn(
          'group/page',
          // 换了页面时直接归位，新页面不用跟着变宽。
          held.path === pathname && 'transition-[padding] duration-400 ease-[cubic-bezier(0.16,1,0.3,1)]',
        )}
        style={{ paddingInlineEnd: room ? `calc(${width} + 0.625rem)` : '0px' }}
      >
        {children}
      </div>
    </DockContext>
  );
}

/** 列表变窄时会重新排，刚点开的那一条留在原来的高度，不从鼠标下面跑开。页面停在最上面时标题也要看得到，挤出屏幕才滚。 */
function useKeptInView(room: boolean, page: { current: HTMLElement | null }) {
  const before = useRef(room);
  useLayoutEffect(() => {
    if (before.current === room) return;
    before.current = room;
    const record = openRecord() ?? last.current;
    if (!record || !page.current) return;
    const row = recordRow(record);
    const top = row.getBoundingClientRect().top;
    let resting = window.scrollY === 0;
    const keep = () => {
      if (!row.isConnected) return;
      const now = row.getBoundingClientRect();
      resting &&= now.bottom <= window.innerHeight;
      if (!resting) window.scrollBy({ top: now.top - top, behavior: 'instant' });
    };
    const resizing = new ResizeObserver(keep);
    resizing.observe(page.current);
    const stop = () => {
      clearTimeout(timer);
      resizing.disconnect();
      window.removeEventListener('wheel', stop);
    };
    const timer = setTimeout(stop, 600);
    window.addEventListener('wheel', stop, { passive: true });
    return stop;
  }, [room, page]);
  // 关上时已经没有哪条是开着的，用关之前的那一条。
  const last = useRef<HTMLElement | null>(null);
  useLayoutEffect(() => {
    last.current = openRecord() ?? last.current;
  });
}

/**
 * 抽屉停在旁边时的宽度，不能停时为 null。present 为 true 期间，页面一直让着位置。
 */
export function useDock(present: boolean): string | null {
  const dock = useContext(DockContext);
  const { pathname } = useLocation();
  const width = dock?.width ?? null;
  const docked = width !== null;
  useLayoutEffect(() => (docked && present ? dock?.hold(pathname) : undefined), [dock?.hold, docked, present, pathname]);
  return width;
}

/** 抽屉里再打开的抽屉叠在上面，不去占旁边的位置。 */
export function Undocked({ children }: { children: ReactNode }) {
  return <DockContext value={null}>{children}</DockContext>;
}
