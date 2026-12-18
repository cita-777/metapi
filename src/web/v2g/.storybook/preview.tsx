import type { Preview } from '@storybook/react-vite';
import { mocked, sb } from 'storybook/test';
import { AnimateUIProvider } from '@animate-ui/react/provider';
import { LiquidProvider } from '@/components/liquid-charts/liquid-provider';
import { TooltipProvider } from '@/components/ui/overlays';
import { SidebarProvider } from '@/components/ui/sidebar';
import { I18nProvider } from '@/i18n';
import { DEFAULT_PALETTE, THEME_PALETTES } from '@/state/theme';
import { getAuthSession } from '../../authSession';
import '@/index.css';

// request 是 api 的模块私有函数；替换其传输层，保留业务参数与解析逻辑。
sb.mock('../../apiTransport.ts');
sb.mock('../../authSession.ts');

export default {
  parameters: {
    layout: 'fullscreen',
    backgrounds: { disable: true },
    viewport: {
      options: {
        phone: { name: '手机 375', styles: { width: '375px', height: '812px' }, type: 'mobile' },
        narrow: { name: '小屏 320', styles: { width: '320px', height: '640px' }, type: 'mobile' },
        desktop: { name: '桌面 1280', styles: { width: '1280px', height: '900px' }, type: 'desktop' },
      },
    },
  },
  globalTypes: {
    mode: {
      toolbar: {
        icon: 'mirror', dynamicTitle: true,
        items: [{ value: 'light', title: '浅色' }, { value: 'dark', title: '深色' }],
      },
    },
    palette: {
      toolbar: {
        icon: 'paintbrush', dynamicTitle: true,
        items: THEME_PALETTES.map(({ id, name }) => ({ value: id, title: name })),
      },
    },
  },
  initialGlobals: { mode: 'light', palette: DEFAULT_PALETTE },
  beforeEach() {
    const language = localStorage.getItem('app_language');
    localStorage.setItem('app_language', 'zh');
    mocked(getAuthSession).mockReturnValue({
      generation: 1, token: 'storybook', expiresAt: null, signal: new AbortController().signal,
    });
    return () => {
      if (language === null) localStorage.removeItem('app_language');
      else localStorage.setItem('app_language', language);
    };
  },
  decorators: [
    (Story, { globals }) => {
      const root = document.documentElement;
      root.classList.toggle('dark', globals.mode === 'dark');
      root.classList.toggle('light', globals.mode === 'light');
      root.dataset.theme = globals.mode;
      root.dataset.palette = globals.palette;
      return (
        <I18nProvider>
          <AnimateUIProvider tempo={0.95} checkAnimation="pop">
            <LiquidProvider>
              <TooltipProvider>
                <div className="cb cb-shell-bg min-h-svh text-[var(--cb-text)]">
                  <SidebarProvider>
                    <main className="mx-auto w-full min-w-0 max-w-[1500px] px-4 py-6 lg:px-8 lg:py-7">
                      <Story />
                    </main>
                  </SidebarProvider>
                </div>
              </TooltipProvider>
            </LiquidProvider>
          </AnimateUIProvider>
        </I18nProvider>
      );
    },
  ],
} satisfies Preview;
