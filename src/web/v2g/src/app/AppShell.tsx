import { lazy, Suspense, useEffect, useRef, useState, type CSSProperties, type ReactNode } from 'react';
import { NavLink, useLocation } from 'react-router-dom';
import { motion } from 'motion/react';
import { Languages, LogOut, PanelLeft, RefreshCw, Search, ShieldCheck } from 'lucide-react';
import { Button } from '@/components/ui/button';
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/overlays';
import { Kbd } from '@/components/ui/primitives';
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarInset,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarProvider,
  SidebarText,
  SidebarTrigger,
  useSidebar,
} from '@/components/ui/sidebar';
import { Notifications, toast } from '@/components/ui/toast';
import { DockProvider, NAV_WIDTH } from '@/components/shared/dock';
import { PiMascot } from '@/components/shared/PiMascot';
import { ThemePicker } from '@/components/shared/ThemePicker';
import { NAVIGATION } from '@/components/shared/navigation';
import { cn } from '@/lib/utils';
import { useI18n } from '../../../i18n';
import { api, type AuthInfo } from '../../../api';
import { readSidebarOpen, saveSidebarOpen } from '../../../appLocalState';
import type { AuthSession } from '../../../authSession';
import { AppRoutes } from './AppRoutes';
import { PageErrorBoundary } from './PageErrorBoundary';
import { DOMAIN_IDS, invalidateDomains, useDomainResource } from './domainResources';
import { useKeptFocus } from './useKeptFocus';
import { useScrollPlace } from './useScrollPlace';
import { useThemePreferences } from './ThemePreferences';

const GlobalCommandPalette = lazy(() =>
  import('@/components/shared/GlobalCommandPalette').then((module) => ({
    default: module.GlobalCommandPalette,
  })),
);

const SEARCH_KEYS = /Mac|iPhone|iPad/.test(navigator.platform) ? '⌘K' : 'Ctrl K';

const EXPO: [number, number, number, number] = [0.16, 1, 0.3, 1];

function IconAction({ label, onClick, side = 'top', expanded, children }: {
  label: string;
  onClick: () => void;
  side?: 'top' | 'right';
  expanded?: boolean;
  children: ReactNode;
}) {
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <Button variant="ghost" size="icon-xs" aria-label={label} aria-expanded={expanded} onClick={onClick} className={TOOL}>
          {children}
        </Button>
      </TooltipTrigger>
      <TooltipContent side={side}>{label}</TooltipContent>
    </Tooltip>
  );
}

/** 角落里的图标按钮，平时压低。 */
const TOOL =
  "text-[var(--cb-faint)] hover:text-[var(--cb-text)] aria-expanded:bg-transparent aria-expanded:text-[var(--cb-faint)] aria-expanded:hover:bg-muted aria-expanded:hover:text-[var(--cb-text)] [&_svg:not([class*='size-'])]:size-4";

/** 图标的中心都在离左边 32px 的一条线上，收起时一个也不动。 */
function AppSidebar({ name, onSearch, tools }: {
  name: string;
  onSearch: () => void;
  tools: ReactNode;
}) {
  const { open, isNarrow, setMobileOpen, toggle } = useSidebar();
  const { t } = useI18n();
  const rail = !open && !isNarrow;
  return (
    <Sidebar aria-label={t('主导航')}>
      <SidebarHeader className="h-18 pr-4 pl-[15px]">
        <PiMascot state="idle" size={34} follow className="shrink-0" />
        <SidebarText translate="no" className="text-[0.9375rem] font-semibold tracking-tight">
          {name}
        </SidebarText>
      </SidebarHeader>
      <div className="px-3 pb-1">
        <Tooltip disabled={!rail}>
          <TooltipTrigger asChild>
            <button
              type="button"
              onClick={() => {
                setMobileOpen(false);
                onSearch();
              }}
              aria-label={t('搜索页面与操作')}
              className="flex h-10 w-full cursor-pointer items-center gap-3 rounded-full bg-[var(--cb-well)] px-3 text-control text-[var(--cb-muted)] outline-none transition-colors hover:text-[var(--cb-text)] focus-visible:ring-2 focus-visible:ring-ring md:h-9"
            >
              <Search className="size-4 shrink-0" aria-hidden="true" />
              <SidebarText className="flex flex-1 items-center justify-between gap-2">
                {t('搜索')}
                <Kbd className="max-md:hidden">{SEARCH_KEYS}</Kbd>
              </SidebarText>
            </button>
          </TooltipTrigger>
          <TooltipContent side="right">{t('搜索')}</TooltipContent>
        </Tooltip>
      </div>
      <SidebarContent>
        <SidebarMenu>
          {NAVIGATION.map((item, index) => (
            <SidebarMenuItem key={item.path}>
              {NAVIGATION[index - 1]?.group !== item.group && (
                <SidebarGroupLabel>{t(item.group)}</SidebarGroupLabel>
              )}
              <Tooltip disabled={!rail}>
                <TooltipTrigger asChild>
                  <NavLink
                    to={item.path}
                    end
                    onClick={() => setMobileOpen(false)}
                    className="block rounded-full outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  >
                    {({ isActive }) => (
                      <SidebarMenuButton isActive={isActive}>
                        <item.icon aria-hidden="true" />
                        <SidebarText>{t(item.title)}</SidebarText>
                      </SidebarMenuButton>
                    )}
                  </NavLink>
                </TooltipTrigger>
                <TooltipContent side="right">{t(item.title)}</TooltipContent>
              </Tooltip>
            </SidebarMenuItem>
          ))}
        </SidebarMenu>
      </SidebarContent>
      {/* 展开的按钮始终在左下角，连着点就能来回切。收起时其余几个被右边挡住，快速搜索里也有。 */}
      <SidebarFooter className="flex items-center px-4 pt-2 pb-4">
        {!isNarrow && (
          <IconAction side={rail ? 'right' : 'top'} label={t('展开或收起导航')} expanded={open} onClick={toggle}>
            <PanelLeft />
          </IconAction>
        )}
        <div
          inert={rail}
          className="flex flex-1 justify-between transition-opacity duration-200 group-data-rail/sidebar:opacity-0 max-md:justify-around md:ml-3"
        >
          {tools}
        </div>
      </SidebarFooter>
    </Sidebar>
  );
}

/** 手机上的顶栏。往下滚时收起，往上滚就放出来：手机上的导航只能从这里打开。 */
function PhoneBar({ name, onSearch }: { name: string; onSearch: () => void }) {
  const { t } = useI18n();
  const { pathname } = useLocation();
  const { isNarrow } = useSidebar();
  const [shown, setShown] = useState(true);
  const [lifted, setLifted] = useState(false);
  useEffect(() => setShown(true), [pathname]);
  useEffect(() => {
    let last = window.scrollY;
    const onScroll = () => {
      const y = window.scrollY;
      setLifted(y > 4);
      if (y > 36 && Math.abs(y - last) < 8) return;
      setShown(y <= 36 || y < last);
      last = y;
    };
    onScroll();
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);
  // 贴着顶边吸住的内容跟着顶栏上下。
  useEffect(() => {
    const root = document.documentElement;
    root.toggleAttribute('data-bar-away', !shown);
    return () => root.removeAttribute('data-bar-away');
  }, [shown]);
  if (!isNarrow) return null;
  return (
    <motion.header
      initial={false}
      animate={{ y: shown ? 0 : '-100%' }}
      transition={{ duration: 0.3, ease: EXPO }}
      onFocusCapture={() => setShown(true)}
      className={cn(
        'sticky top-0 z-30 flex h-14 items-center gap-1 bg-[var(--cb-bg)] px-2 transition-shadow duration-300',
        lifted && 'shadow-[0_1px_0_var(--cb-line)]',
      )}
    >
      <SidebarTrigger aria-label={t('展开或收起导航')} size="icon" className="[&_svg:not([class*='size-'])]:size-[18px]" />
      <p translate="no" className="min-w-0 flex-1 truncate text-[0.9375rem] font-semibold tracking-tight">{name}</p>
      <Button variant="ghost" size="icon" aria-label={t('搜索页面与操作')} onClick={onSearch}>
        <Search className="size-[18px]" />
      </Button>
    </motion.header>
  );
}

function ShellFrame({ children, onSearch, tools }: {
  children: ReactNode;
  onSearch: () => void;
  tools: ReactNode;
}) {
  const workspace = useDomainResource(['settings'], (signal) => api.settings.workspace({ signal }));
  const name = workspace.data?.workspaceName ?? 'Metapi';
  return (
    <>
      <AppSidebar name={name} onSearch={onSearch} tools={tools} />
      <SidebarInset>
        <PhoneBar name={name} onSearch={onSearch} />
        <DockProvider>{children}</DockProvider>
      </SidebarInset>
    </>
  );
}

export function AppShell({
  session,
  authInfo,
  onLogout,
}: {
  session: AuthSession;
  authInfo: AuthInfo;
  onLogout: () => void;
}) {
  const location = useLocation();
  const { t, language, toggleLanguage } = useI18n();
  const { palette, setPalette, dark, setDark, mode, setMode } =
    useThemePreferences();
  const [cmdOpen, setCmdOpen] = useState(false);
  const [infoOpen, setInfoOpen] = useState(false);
  const content = useRef<HTMLDivElement>(null);
  const focusedPath = useRef(location.pathname);
  useScrollPlace();
  useKeptFocus();
  useEffect(() => () => toast.settle(), [location.pathname]);
  // 从快速搜索跳转后，打开前的焦点已经随旧页面消失，放到新页面的内容上。
  useEffect(() => {
    if (cmdOpen || focusedPath.current === location.pathname) return;
    focusedPath.current = location.pathname;
    // 搜索框关闭时会先归还一次焦点，等它完成。
    const frame = requestAnimationFrame(() => {
      if (document.activeElement === document.body) content.current?.focus({ preventScroll: true });
    });
    return () => cancelAnimationFrame(frame);
  }, [cmdOpen, location.pathname]);
  useEffect(() => {
    const openCommand = (event: KeyboardEvent) => {
      if (
        event.isComposing ||
        event.keyCode === 229 ||
        !(event.metaKey || event.ctrlKey) ||
        event.key.toLowerCase() !== 'k'
      )
        return;
      if (document.querySelector('[data-workbench-modal]:not([hidden])'))
        return;
      event.preventDefault();
      setCmdOpen(true);
    };
    window.addEventListener('keydown', openCommand);
    return () => window.removeEventListener('keydown', openCommand);
  }, []);
  const pageTitle = t(
    NAVIGATION.find((item) => item.path === location.pathname)?.title ??
      '仪表盘',
  );
  useEffect(() => {
    document.title = `${pageTitle} · Metapi`;
  }, [pageTitle]);

  const refresh = () => invalidateDomains(DOMAIN_IDS);
  const tools = (
    <>
      <IconAction label={t('刷新数据')} onClick={refresh}><RefreshCw /></IconAction>
      <ThemePicker side="top" className={TOOL} palette={palette} onPaletteChange={setPalette} mode={mode} onModeChange={setMode} />
      <IconAction label={language === 'zh' ? 'Switch to English' : '切换到中文'} onClick={toggleLanguage}>
        <Languages />
      </IconAction>
      <IconAction label={t('当前会话')} onClick={() => setInfoOpen(true)}><ShieldCheck /></IconAction>
    </>
  );

  return (
    <div className="cb cb-shell-bg min-h-svh text-[var(--cb-text)]">
      <Button
        size="sm"
        onClick={() => content.current?.focus({ preventScroll: true })}
        className="sr-only focus-visible:not-sr-only focus-visible:fixed! focus-visible:top-4 focus-visible:left-4 focus-visible:z-50 focus-visible:h-9 focus-visible:px-4"
      >
        {t('跳到内容')}
      </Button>
      <Notifications>
        <TooltipProvider>
          <SidebarProvider
            defaultOpen={readSidebarOpen()}
            onOpenChange={saveSidebarOpen}
            style={{ '--sidebar-width': NAV_WIDTH.open, '--sidebar-rail': NAV_WIDTH.rail } as CSSProperties}
          >
            <ShellFrame onSearch={() => setCmdOpen(true)} tools={tools}>
              <div
                ref={content}
                tabIndex={-1}
                className="mx-auto w-full min-w-0 max-w-[1520px] px-4 pt-2 pb-12 outline-none transition-[padding] duration-400 ease-[cubic-bezier(0.16,1,0.3,1)] md:px-6 md:pt-8 lg:px-10 group-data-docked/page:md:pr-5"
              >
                <PageErrorBoundary resetKey={location.pathname}>
                  <Suspense
                    fallback={
                      <p
                        role="status"
                        className="py-16 text-center text-sm text-muted-foreground"
                      >
                        {t('正在打开工作区…')}
                      </p>
                    }
                  >
                    <AppRoutes />
                  </Suspense>
                </PageErrorBoundary>
              </div>
            </ShellFrame>
          </SidebarProvider>
          {cmdOpen && (
            <Suspense fallback={null}>
              <GlobalCommandPalette
                open={cmdOpen}
                onOpenChange={setCmdOpen}
                dark={dark}
                onToggleDark={() => setDark(!dark)}
                palette={palette}
                onPaletteChange={setPalette}
                onRefresh={refresh}
              />
            </Suspense>
          )}
          <Dialog open={infoOpen} onOpenChange={setInfoOpen}>
            <DialogContent closeLabel={t('关闭会话信息')}>
              <DialogHeader>
                <div className="flex items-center gap-3.5">
                  <PiMascot state="idle" size={52} />
                  <div className="min-w-0">
                    <DialogTitle>{t('当前会话')}</DialogTitle>
                  </div>
                </div>
              </DialogHeader>
              <DialogBody className="space-y-3 text-sm leading-relaxed text-muted-foreground">
                <div className="flex justify-between gap-4">
                  <span>{t('管理员令牌')}</span>
                  <code>{authInfo.masked}</code>
                </div>
                <div className="flex justify-between gap-4">
                  <span>{t('会话到期时间')}</span>
                  <time
                    dateTime={
                      session.expiresAt
                        ? new Date(session.expiresAt).toISOString()
                        : undefined
                    }
                  >
                    {session.expiresAt
                      ? new Date(session.expiresAt).toLocaleString(
                          language === 'zh' ? 'zh-CN' : 'en-US',
                        )
                      : '—'}
                  </time>
                </div>
              </DialogBody>
              <DialogFooter>
                <Button variant="secondary" onClick={() => setInfoOpen(false)}>
                  {t('关闭')}
                </Button>
                <Button onClick={onLogout}>
                  <LogOut />
                  {t('退出登录')}
                </Button>
              </DialogFooter>
            </DialogContent>
          </Dialog>
        </TooltipProvider>
      </Notifications>
    </div>
  );
}
