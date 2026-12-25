import { lazy, Suspense, useEffect, useRef, useState, type CSSProperties, type ReactNode } from 'react';
import { NavLink, useLocation } from 'react-router-dom';
import { motion } from 'motion/react';
import {
  Languages,
  LogOut,
  Moon,
  RefreshCw,
  ShieldCheck,
  Sun,
  Search,
} from 'lucide-react';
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
  SidebarGroup,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarInset,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarProvider,
  SidebarTrigger,
  useSidebar,
} from '@/components/ui/sidebar';
import { Notifications } from '@/components/ui/toast';
import { PiMascot } from '@/components/shared/PiMascot';
import { ThemePicker } from '@/components/shared/ThemePicker';
import { NAVIGATION } from '@/components/shared/navigation';
import { useI18n } from '../../../i18n';
import { api, type AuthInfo } from '../../../api';
import type { AuthSession } from '../../../authSession';
import { AppRoutes } from './AppRoutes';
import { PageErrorBoundary } from './PageErrorBoundary';
import { DOMAIN_IDS, invalidateDomains, useDomainResource } from './domainResources';
import { useThemePreferences } from './ThemePreferences';

const GlobalCommandPalette = lazy(() =>
  import('@/components/shared/GlobalCommandPalette').then((module) => ({
    default: module.GlobalCommandPalette,
  })),
);

const SEARCH_KEYS = /Mac|iPhone|iPad/.test(navigator.platform) ? '⌘K' : 'Ctrl K';

function IconAction({ label, onClick, children }: {
  label: string;
  onClick: () => void;
  children: ReactNode;
}) {
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <Button variant="ghost" size="icon-sm" aria-label={label} onClick={onClick}>
          {children}
        </Button>
      </TooltipTrigger>
      <TooltipContent>{label}</TooltipContent>
    </Tooltip>
  );
}

function AppSidebar({
  onOpenInfo,
  onLogout,
}: {
  onOpenInfo: () => void;
  onLogout: () => void;
}) {
  const { setMobileOpen } = useSidebar();
  const workspace = useDomainResource(['settings'], (signal) => api.getWorkspaceInfo({ signal }));
  const { t } = useI18n();
  return (
    <Sidebar aria-label={t('主导航')}>
      <SidebarHeader className="gap-2.5 px-4 py-4">
        <PiMascot state="idle" size={34} follow className="shrink-0" />
        <p translate="no" className="min-w-0 truncate text-base font-semibold tracking-tight">
          {workspace.data?.workspaceName ?? 'Metapi'}
        </p>
      </SidebarHeader>
      <SidebarContent className="px-2.5">
        <SidebarGroup>
          <SidebarMenu>
            {NAVIGATION.map((item, index) => (
              <SidebarMenuItem key={item.path}>
                {(index === 0 ||
                  NAVIGATION[index - 1]?.group !== item.group) && (
                  <SidebarGroupLabel>{t(item.group)}</SidebarGroupLabel>
                )}
                <NavLink
                  to={item.path}
                  end
                  onClick={() => setMobileOpen(false)}
                >
                  {({ isActive }) => (
                    <SidebarMenuButton asChild isActive={isActive}>
                      <span>
                        <item.icon />
                        <span>{t(item.title)}</span>
                      </span>
                    </SidebarMenuButton>
                  )}
                </NavLink>
              </SidebarMenuItem>
            ))}
          </SidebarMenu>
        </SidebarGroup>
      </SidebarContent>
      <SidebarFooter className="flex items-center justify-between gap-1 space-y-0 border-t border-[var(--cb-line)] px-2.5 py-2">
        <Button
          variant="ghost"
          size="sm"
          onClick={onLogout}
          className="text-[var(--cb-muted)] hover:text-[var(--cb-text)]"
        >
          <LogOut />
          {t('退出登录')}
        </Button>
        <IconAction label={t('当前会话')} onClick={onOpenInfo}>
          <ShieldCheck />
        </IconAction>
      </SidebarFooter>
    </Sidebar>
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
  const [headerShown, setHeaderShown] = useState(true);
  const [cmdOpen, setCmdOpen] = useState(false);
  const [infoOpen, setInfoOpen] = useState(false);
  const content = useRef<HTMLDivElement>(null);
  const focusedPath = useRef(location.pathname);
  useEffect(() => {
    window.scrollTo({ top: 0, behavior: 'instant' });
    setHeaderShown(true);
  }, [location.pathname]);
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
  // 往下滚时收起顶栏，往上滚就放出来：手机上的导航只能从顶栏打开。
  useEffect(() => {
    let last = window.scrollY;
    const onScroll = () => {
      const y = window.scrollY;
      if (y > 36 && Math.abs(y - last) < 8) return;
      setHeaderShown(y <= 36 || y < last);
      last = y;
    };
    onScroll();
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);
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
            style={{ '--sidebar-width': '15.75rem' } as CSSProperties}
          >
            <AppSidebar
              onOpenInfo={() => setInfoOpen(true)}
              onLogout={onLogout}
            />
            <SidebarInset>
              <motion.header
                initial={false}
                animate={{
                  y: headerShown ? 0 : -86,
                  opacity: headerShown ? 1 : 0,
                  scale: headerShown ? 1 : 0.985,
                }}
                transition={{ duration: 0.3, ease: [0.16, 1, 0.3, 1] }}
                onFocusCapture={() => setHeaderShown(true)}
                className={
                  headerShown
                    ? '@container/topbar sticky top-4 z-30 mx-4 mt-4 lg:mx-8'
                    : '@container/topbar pointer-events-none sticky top-4 z-30 mx-4 mt-4 lg:mx-8'
                }
              >
                <div className="mx-auto flex h-[56px] w-full max-w-[1436px] items-center justify-between gap-3 rounded-full bg-[var(--cb-surface)] px-4 shadow-[inset_0_0_0_1px_var(--cb-line),var(--cb-shadow)]">
                  <div className="flex min-w-0 items-center gap-2">
                    <SidebarTrigger
                      aria-label={t('展开或收起导航')}
                      className="[&_svg:not([class*='size-'])]:size-4"
                    />
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => setCmdOpen(true)}
                      aria-label={t('搜索页面与操作')}
                      className="h-9 gap-2.5 rounded-full bg-[var(--cb-well)] px-3 text-xs text-[var(--cb-muted)] hover:text-[var(--cb-text)] sm:w-56 sm:justify-start"
                    >
                      <Search className="size-3.5 shrink-0" />
                      <span className="hidden sm:inline">{t('搜索')}</span>
                      <Kbd className="ml-auto hidden sm:inline-flex">{SEARCH_KEYS}</Kbd>
                    </Button>
                  </div>
                  <div className="flex shrink-0 items-center gap-1">
                    <IconAction label={t('刷新数据')} onClick={() => invalidateDomains(DOMAIN_IDS)}>
                      <RefreshCw />
                    </IconAction>
                    <ThemePicker
                      palette={palette}
                      onPaletteChange={setPalette}
                      mode={mode}
                      onModeChange={setMode}
                    />
                    <IconAction
                      label={t(dark ? '切换至浅色外观' : '切换至深色外观')}
                      onClick={() => setDark(!dark)}
                    >
                      {dark ? <Sun /> : <Moon />}
                    </IconAction>
                    <IconAction
                      label={language === 'zh' ? 'Switch to English' : '切换到中文'}
                      onClick={toggleLanguage}
                    >
                      <Languages />
                    </IconAction>
                  </div>
                </div>
              </motion.header>
              <div
                ref={content}
                tabIndex={-1}
                className="mx-auto w-full min-w-0 max-w-[1500px] px-4 py-6 outline-none lg:px-8 lg:py-7"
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
            </SidebarInset>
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
                onRefresh={() => invalidateDomains(DOMAIN_IDS)}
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
