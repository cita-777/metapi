import { lazy, Suspense, useEffect, useState, type CSSProperties } from 'react';
import { NavLink, useLocation } from 'react-router-dom';
import { motion } from 'motion/react';
import {
  ChevronRight,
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
import { Separator } from '@/components/ui/controls';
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
import { PiButton, PiMascot } from '@/components/shared/PiMascot';
import { ThemePicker } from '@/components/shared/ThemePicker';
import { NAVIGATION } from '@/components/shared/navigation';
import { useI18n } from '../../../i18n';
import { api, type AuthInfo } from '../../../api';
import type { AuthSession } from '../../../authSession';
import { AppRoutes } from './AppRoutes';
import { DOMAIN_IDS, invalidateDomains, useDomainResource } from './domainResources';
import { useThemePreferences } from './ThemePreferences';

const GlobalCommandPalette = lazy(() =>
  import('@/components/shared/GlobalCommandPalette').then((module) => ({
    default: module.GlobalCommandPalette,
  })),
);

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
        <div className="flex size-10 shrink-0 items-center justify-center rounded-xl border border-[var(--cb-line)] bg-[var(--cb-well)]">
          <PiMascot state="idle" size={34} follow />
        </div>
        <div className="min-w-0">
          <p translate="no" className="truncate text-base font-semibold tracking-tight">
            {workspace.data?.workspaceName ?? 'Metapi'}
          </p>
          <p className="truncate text-xs text-muted-foreground">
            {t('AI 网关管理工作台')}
          </p>
        </div>
      </SidebarHeader>
      <SidebarContent className="px-2.5">
        <SidebarGroup>
          <SidebarMenu>
            {NAVIGATION.map((item, index) => (
              <SidebarMenuItem key={item.path}>
                {(index === 0 ||
                  NAVIGATION[index - 1]?.group !== item.group) && (
                  <SidebarGroupLabel className="mt-3">
                    {t(item.group)}
                  </SidebarGroupLabel>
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
        <Separator className="my-3" />
        <SidebarGroup>
          <div className="flex items-center gap-3 rounded-[18px] border border-[var(--cb-line)] bg-[var(--cb-surface-2)] p-3 text-xs">
            <PiButton
              state="idle"
              size={48}
              bubbleSide="top"
              label={t('和 Metapi 吉祥物 π 打个招呼')}
              greeting={t('欢迎回来，工作区已就绪。')}
            />
            <Button
              size="xs"
              variant="secondary"
              className="flex-1 justify-center"
              onClick={() => invalidateDomains(DOMAIN_IDS)}
            >
              <RefreshCw className="size-3" />
              {t('刷新数据')}
            </Button>
          </div>
        </SidebarGroup>
      </SidebarContent>
      <SidebarFooter className="gap-1 border-t border-[var(--cb-line)] px-3 py-3">
        <button
          type="button"
          onClick={onOpenInfo}
          className="glass-focus flex w-full cursor-pointer items-center gap-2 rounded-xl px-2.5 py-2 text-start text-xs font-medium text-[var(--cb-muted)] transition-colors hover:bg-[var(--cb-well)] hover:text-[var(--cb-text)]"
        >
          <ShieldCheck className="size-3.5 shrink-0 text-[var(--cb-primary)]" />
          <span className="min-w-0 flex-1 truncate">{t('当前会话')}</span>
        </button>
        <button
          type="button"
          onClick={onLogout}
          className="glass-focus flex w-full cursor-pointer items-center gap-2 rounded-xl px-2.5 py-2 text-start text-xs font-medium text-[var(--cb-muted)] transition-colors hover:bg-[var(--cb-well)] hover:text-[var(--cb-text)]"
        >
          <LogOut className="size-3.5" />
          {t('退出登录')}
        </button>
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
  const [atTop, setAtTop] = useState(true);
  const [cmdOpen, setCmdOpen] = useState(false);
  const [infoOpen, setInfoOpen] = useState(false);
  useEffect(() => {
    window.scrollTo({ top: 0, behavior: 'instant' });
    setAtTop(true);
  }, [location.pathname]);
  useEffect(() => {
    const onScroll = () => setAtTop(window.scrollY <= 36);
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
                  y: atTop ? 0 : -86,
                  opacity: atTop ? 1 : 0,
                  scale: atTop ? 1 : 0.985,
                }}
                transition={{ duration: 0.3, ease: [0.16, 1, 0.3, 1] }}
                className={
                  atTop
                    ? '@container/topbar sticky top-4 z-30 mx-4 mt-4 lg:mx-8'
                    : '@container/topbar pointer-events-none sticky top-4 z-30 mx-4 mt-4 lg:mx-8'
                }
              >
                <div className="flex h-[56px] w-full items-center justify-between gap-3 rounded-full bg-[var(--cb-surface)] px-4 shadow-[inset_0_0_0_1px_var(--cb-line),var(--cb-shadow)]">
                  <div className="flex min-w-0 items-center gap-2">
                    <SidebarTrigger
                      aria-label={t('展开或收起导航')}
                      className="[&_svg:not([class*='size-'])]:size-4"
                    />
                    <span className="hidden text-xs font-medium text-[var(--cb-muted)] sm:inline">
                      Metapi
                    </span>
                    <ChevronRight className="hidden size-3.5 text-[var(--cb-faint)] sm:inline" />
                    <span className="hidden truncate text-sm font-semibold tracking-[-0.01em] text-[var(--cb-text)] sm:inline">
                      {pageTitle}
                    </span>
                  </div>
                  <div className="flex shrink-0 items-center gap-1 @lg/topbar:gap-1.5">
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => setCmdOpen(true)}
                      aria-label={t('搜索页面与操作')}
                      className="h-9 gap-2.5 rounded-full bg-[var(--cb-well)] px-2.5 text-xs text-[var(--cb-muted)] hover:text-[var(--cb-text)] @lg/topbar:px-3.5"
                    >
                      <Search className="size-3.5 shrink-0 text-[var(--cb-muted)]" />
                      <span className="hidden whitespace-nowrap @3xl/topbar:inline">
                        {t('搜索页面与操作')}
                      </span>
                      <Kbd className="hidden @3xl/topbar:inline-flex">⌘K</Kbd>
                    </Button>
                    <ThemePicker
                      palette={palette}
                      onPaletteChange={setPalette}
                      dark={dark}
                      onDarkChange={setDark}
                      mode={mode}
                      onModeChange={setMode}
                    />
                    <Tooltip>
                      <TooltipTrigger asChild>
                        <Button
                          variant="ghost"
                          size="icon-sm"
                          aria-label={t(
                            dark ? '切换至浅色外观' : '切换至深色外观',
                          )}
                          onClick={() => setDark(!dark)}
                        >
                          {dark ? <Sun /> : <Moon />}
                        </Button>
                      </TooltipTrigger>
                      <TooltipContent>
                        {t(dark ? '浅色外观' : '深色外观')}
                      </TooltipContent>
                    </Tooltip>
                    <Button
                      variant="ghost"
                      size="icon-sm"
                      onClick={toggleLanguage}
                      aria-label={
                        language === 'zh' ? 'Switch to English' : '切换到中文'
                      }
                    >
                      <Languages />
                    </Button>
                  </div>
                </div>
              </motion.header>
              <div className="mx-auto w-full min-w-0 max-w-[1500px] px-4 py-6 lg:px-8 lg:py-7">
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
