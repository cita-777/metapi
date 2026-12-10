import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ReactNode } from 'react';
import { act, create } from 'react-test-renderer';
import { collectText, flushMicrotasks } from './test-utils/renderer.js';
import { MemoryRouter } from 'react-router-dom';
import App from './App.js';

import { api } from './api.js';
import { getAuthToken, persistAuthSession } from './authSession.js';

vi.mock('react-dom', async () => {
  const actual = await vi.importActual<typeof import('react-dom')>('react-dom');
  return {
    ...actual,
    createPortal: (node: unknown) => node,
  };
});

vi.mock('./components/SearchModal.js', () => ({
  default: () => null,
}));

vi.mock('./components/NotificationPanel.js', () => ({
  default: () => null,
}));

vi.mock('./components/TooltipLayer.js', () => ({
  default: () => null,
}));

vi.mock('./components/useAnimatedVisibility.js', () => ({
  useAnimatedVisibility: (open: boolean) => ({
    shouldRender: open,
    isVisible: open,
  }),
}));

vi.mock('./i18n.js', () => ({
  I18nProvider: ({ children }: { children: ReactNode }) => children,
  useI18n: () => ({
    language: 'zh',
    toggleLanguage: vi.fn(),
    t: (text: string) => text,
  }),
}));

vi.mock('./pages/Dashboard.js', () => ({
  default: ({ adminName }: { adminName?: string }) => <div>{adminName || 'Dashboard'}</div>,
}));

vi.mock('./pages/OAuthManagement.js', () => ({
  default: () => <main>OAuth 页面</main>,
}));

function createLocalStorage() {
  const store = new Map<string, string>([
    ['metapi.theme.mode', 'light'],
    ['metapi.firstUseDocReminder', '1'],
    ['metapi.userProfile', JSON.stringify({
      name: '管理员',
      avatarSeed: 'seed-1',
      avatarStyle: 'identicon',
    })],
  ]);

  return {
    getItem: (key: string) => store.get(key) ?? null,
    setItem: (key: string, value: string) => {
      store.set(key, String(value));
    },
    removeItem: (key: string) => {
      store.delete(key);
    },
  };
}

function setupRuntime(width: number) {
  const matchMedia = (query: string) => ({
    matches: query.includes('prefers-color-scheme')
      ? false
      : width <= 768,
    media: query,
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
    addListener: vi.fn(),
    removeListener: vi.fn(),
    dispatchEvent: vi.fn(),
    onchange: null,
  });

  const documentElementAttributes = new Map<string, string>();
  const documentElement = {
    setAttribute: (name: string, value: string) => {
      documentElementAttributes.set(name, value);
    },
    getAttribute: (name: string) => documentElementAttributes.get(name) ?? null,
  };

  vi.stubGlobal('localStorage', createLocalStorage());
  persistAuthSession(undefined, 'admin-a');
  vi.stubGlobal('window', {
    innerWidth: width,
    matchMedia,
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
  });
  vi.stubGlobal('document', {
    body: { style: {} },
    documentElement,
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
  });
}

describe('App navigation and responsive layout', () => {
  let renderer: WebTestRenderer | undefined;

  async function renderApp(width: number, path = '/') {
    setupRuntime(width);
    await act(async () => {
      renderer = create(<MemoryRouter initialEntries={[path]}><App /></MemoryRouter>);
    });
    await flushMicrotasks(3);
    return renderer!.root;
  }

  beforeEach(() => {
    vi.clearAllMocks();
    vi.useFakeTimers();
    vi.spyOn(api, 'getEvents').mockResolvedValue([]);
  });

  afterEach(async () => {
    await act(async () => { renderer?.unmount(); });
    renderer = undefined;
    vi.runOnlyPendingTimers();
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it.each([
    { width: 767, expectedLayout: 'mobile', hasHamburger: true },
    { width: 768, expectedLayout: 'mobile', hasHamburger: true },
    { width: 769, expectedLayout: 'desktop', hasHamburger: false },
  ])('uses the shared breakpoint at width $width', async ({ width, expectedLayout, hasHamburger }) => {
    const root = await renderApp(width);
    const hamburgerButtons = root.findAllByType('button').filter((button) => button.props['aria-label'] === '打开导航');

    expect(document.documentElement.getAttribute('data-layout')).toBe(expectedLayout);
    expect(hamburgerButtons).toHaveLength(hasHamburger ? 1 : 0);
  });

  it('opens and closes the mobile navigation drawer', async () => {
    const root = await renderApp(768);
    await act(async () => { root.findByProps({ 'aria-label': '打开导航' }).props.onClick(); });
    expect(collectText(root)).toContain('导航菜单');

    await act(async () => { root.findByProps({ 'aria-label': '关闭导航' }).props.onClick(); });
    await act(async () => { vi.advanceTimersByTime(300); });
    expect(collectText(root)).not.toContain('导航菜单');
  });

  it('returns to login immediately on an authenticated rejection and restores the deep link after login', async () => {
    const root = await renderApp(1024, '/oauth');
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(Response.json({ error: 'Invalid token' }, { status: 401 }))
      .mockResolvedValueOnce(Response.json({ error: 'IP not allowed' }, { status: 403 }))
      .mockResolvedValueOnce(Response.json({ masked: 'b***' }));
    vi.stubGlobal('fetch', fetchMock);

    await act(async () => { await expect(api.getSites()).rejects.toMatchObject({ status: 401 }); });
    expect(root.findAllByType('aside')).toHaveLength(0);
    const input = root.findByProps({ id: 'admin-token-input' });
    await act(async () => { input.props.onChange({ target: { value: 'admin-b' } }); });
    const submit = root.findByProps({ className: 'btn btn-primary login-auth-submit' });
    await act(async () => { await submit.props.onClick(); });
    expect(collectText(root)).toContain('当前 IP 不在管理白名单中');
    expect(getAuthToken()).toBeNull();

    await act(async () => { await submit.props.onClick(); });
    expect(getAuthToken()).toBe('admin-b');
    expect(collectText(root)).toContain('OAuth 页面');
  });

  it('groups connection, OAuth and downstream key management under 控制台 and serves the OAuth route', async () => {
    const root = await renderApp(1024, '/oauth');
    const sidebar = root.findByType('aside');
    const consoleGroup = sidebar.findAllByProps({ className: 'sidebar-group' }).find((group) =>
      collectText(group.findByProps({ className: 'sidebar-group-label' })) === '控制台',
    );
    expect(consoleGroup).toBeDefined();
    const links = consoleGroup!.findAllByType('a').map((link) => [link.props.href, collectText(link)]);
    expect(links).toEqual(expect.arrayContaining([
      ['/accounts', '连接管理'],
      ['/oauth', 'OAuth 管理'],
      ['/downstream-keys', '下游密钥'],
    ]));
    expect(sidebar.findAllByType('a').map((link) => link.props.href)).not.toContain('/tokens');
    await vi.waitFor(() => expect(collectText(root)).toContain('OAuth 页面'));
  });

  it('shows tooltips on collapsed sidebar links and keeps the topbar controls tooltip-free', async () => {
    const root = await renderApp(1024);
    const sidebar = root.findByType('aside');
    const links = sidebar.findAllByType('a');
    const labels = links.map(collectText);
    expect(labels).toContain('连接管理');
    expect(links.every((link) => link.props['data-tooltip'] === undefined)).toBe(true);
    await act(async () => { sidebar.findByProps({ className: 'sidebar-collapse-btn' }).props.onClick(); });
    expect(sidebar.findAllByType('a').map((link) => link.props['data-tooltip'])).toEqual(labels);

    const controls = root.findByProps({ className: 'topbar-right' });
    expect(controls.findAllByType('button').length).toBeGreaterThan(0);
    expect(controls.findAll((node) => node.props['data-tooltip'] !== undefined)).toHaveLength(0);
  });
});
