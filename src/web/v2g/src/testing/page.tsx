import type { ManagementAccount } from '../../../../shared/managementResources';
import type { ReactNode } from 'react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, expect, vi } from 'vitest';
import { ThemePreferencesProvider } from '@/app/ThemePreferences';
import { TooltipProvider } from '@/components/ui/overlays';
import { SidebarProvider } from '@/components/ui/sidebar';
import { Notifications } from '@/components/ui/toast';
import { clearAuthSession, persistAuthSession } from '../../../authSession';
import { I18nProvider } from '../i18n';

/** 测试里的服务端收到的一次请求。 */
export interface ServedRequest {
  method: string;
  path: string;
  query: URLSearchParams;
  /** 路径里的参数，例如 `/api/sites/:id` 的 `id`。 */
  params: Record<string, string>;
  /** 解析后的 JSON 请求体，没有时是 undefined。 */
  body: unknown;
}

/** 直接给返回的 JSON，或者用函数按请求决定；要返回错误状态时用 reply()。 */
type Reply = unknown;

const DESKTOP = 1440;
let viewport = DESKTOP;
const replies = new Map<string, Reply>();
const received: { route: string; request: ServedRequest }[] = [];
const unexpected: string[] = [];
const clipboard: string[] = [];

function matchRoute(method: string, path: string) {
  for (const route of replies.keys()) {
    const [routeMethod, pattern = ''] = route.split(' ');
    const wanted = pattern.split('/');
    const actual = path.split('/');
    if (routeMethod !== method || wanted.length !== actual.length) continue;
    const params: Record<string, string> = {};
    const same = wanted.every((part, index) => {
      if (!part.startsWith(':')) return part === actual[index];
      params[part.slice(1)] = decodeURIComponent(actual[index]!);
      return true;
    });
    if (same) return { route, params };
  }
  return undefined;
}

async function answer(input: RequestInfo | URL, init: RequestInit = {}): Promise<Response> {
  const { pathname: path, searchParams: query } = new URL(String(input), 'http://localhost');
  const method = init.method ?? 'GET';
  const found = matchRoute(method, path);
  if (!found) {
    unexpected.push(`${method} ${path}`);
    return reply(501, { message: `测试没有准备接口 ${method} ${path}` });
  }
  const body = typeof init.body === 'string' ? JSON.parse(init.body) : (init.body ?? undefined);
  const dataRpc = /^\/api\/trpc\/(?:accountTokens\.|downstreamKeys\.|dashboard\.|catalog\.|messages\.|usage\.|search$)/.test(path);
  // 测试按字段查看输入。实际 POST 正文原样留给需要检查请求形状的用例。
  const fields = dataRpc ? (method === 'GET' ? JSON.parse(query.get('input') ?? '{}') : body) : undefined;
  const params = found.params;
  if (fields?.id !== undefined) params.id = String(fields.id);
  const request = { method, path, query: fields ? new URLSearchParams(fields) : query, params, body };
  received.push({ route: found.route, request });
  const prepared = replies.get(found.route);
  const result: unknown = typeof prepared === 'function' ? await prepared(request) : prepared;
  if (result instanceof Response) return result.clone();
  if (method === 'GET' && path === '/api/accounts' && result && typeof result === 'object' && 'accounts' in result && Array.isArray(result.accounts)) {
    const accounts = result.accounts.map(({ balance, balanceUsed, site, ...row }: ManagementAccount) => ({
      ...row, displayName: row.displayName || row.username || '#' + row.id,
      site: { id: site.id, name: site.name, url: site.url, status: site.status, platform: site.platform },
      balanceUsd: balance, balanceUsedUsd: balanceUsed ?? null, todaySpendUsd: null,
    }));
    return reply(200, { generatedAt: 'now', sites: [], ...result, accounts });
  }
  if (method === 'POST' && (path === '/api/accounts' || /^\/api\/oauth\/(?:providers|connections)\/[^/]+\/sessions$/.test(path))) return reply(201, result);
  return reply(200, dataRpc || /^\/api\/trpc\/(sites|accounts|oauth|checkin)\./.test(path) ? { result: { data: result } } : result);
}

/** 指定状态码的 JSON 响应，例如 `reply(409, { message: '连接已被修改' })`。 */
export function reply(status: number, body: unknown = {}): Response {
  return new Response(JSON.stringify(body ?? null), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

export function readReceipt({ body }: ServedRequest) {
  const { ids } = body as { ids: number[] };
  return { items: ids.map(id => ({ id, status: 'marked' })), affected: ids.length, globalUnread: 0 };
}

/** 测试用的服务端。界面请求了没有准备的接口时，测试会在结束时失败并列出这些接口。 */
export const server = {
  /** 键是“方法 路径”，路径参数写成 `:id`，不含查询串。同一个接口再写一次就覆盖。 */
  on(routes: Record<string, Reply>) {
    for (const [route, value] of Object.entries(routes)) replies.set(route, value);
  },
  /** 某个接口收到过的请求，键的写法和 on() 相同。 */
  requests(route: string): ServedRequest[] {
    return received.filter((item) => item.route === route).map((item) => item.request);
  },
  /** 收到过的写请求，写成“方法 实际路径”，用来确认一次操作没有多发请求。 */
  writes(): string[] {
    return received
      .filter(({ request }) => request.method !== 'GET' && !['/api/trpc/search', '/api/trpc/messages.events', '/api/trpc/messages.announcements', '/api/trpc/usage.page', '/api/trpc/usage.summary', '/api/trpc/usage.export'].includes(request.path))
      .map(({ request }) => `${request.method} ${request.path}`);
  },
};

/** 写进剪贴板的内容，按先后顺序。 */
export const copied = (): readonly string[] => clipboard;

function matchesMedia(query: string): boolean {
  const max = /max-width:\s*(\d+)/.exec(query);
  if (max) return viewport <= Number(max[1]);
  const min = /min-width:\s*(\d+)/.exec(query);
  if (min) return viewport >= Number(min[1]);
  // 动画直接到终点，测试不用等。动画库的查询不带“: reduce”。
  return /prefers-reduced-motion(?::\s*reduce)?\)/.test(query);
}

class Observer {
  observe() {}
  unobserve() {}
  disconnect() {}
  takeRecords() {
    return [];
  }
}

/** 在测试文件顶层调用一次：每条测试都从干净的浏览器和服务端开始。 */
export function setupPageTests(): void {
  beforeEach(() => {
    viewport = DESKTOP;
    replies.clear();
    received.length = 0;
    unexpected.length = 0;
    clipboard.length = 0;
    // jsdom 没有实现下面这些浏览器接口。
    Object.defineProperties(Element.prototype, {
      getAnimations: { configurable: true, value: () => [] },
      scrollIntoView: { configurable: true, value: () => {} },
      animate: {
        configurable: true,
        value: () => ({ cancel() {}, finish() {}, finished: Promise.resolve() }),
      },
    });
    vi.stubGlobal('SVGGeometryElement', class extends SVGElement {});
    vi.stubGlobal('ResizeObserver', Observer);
    vi.stubGlobal('IntersectionObserver', Observer);
    vi.stubGlobal('matchMedia', (query: string) => ({
      media: query,
      get matches() {
        return matchesMedia(query);
      },
      addEventListener() {},
      removeEventListener() {},
    }));
    vi.stubGlobal('scrollTo', () => {});
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: {
        writeText: async (text: string) => {
          clipboard.push(text);
        },
      },
    });
    const stored = new Map([['app_language', 'zh']]);
    vi.stubGlobal('localStorage', {
      getItem: (key: string) => stored.get(key) ?? null,
      setItem: (key: string, value: string) => void stored.set(key, value),
      removeItem: (key: string) => void stored.delete(key),
    });
    vi.stubGlobal('fetch', answer);
    persistAuthSession(undefined, 'test-admin-token');
  });
  afterEach(() => {
    cleanup();
    clearAuthSession();
    Reflect.deleteProperty(Element.prototype, 'getAnimations');
    Reflect.deleteProperty(Element.prototype, 'animate');
    Reflect.deleteProperty(navigator, 'clipboard');
    vi.useRealTimers();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
    expect(unexpected, '界面请求了测试没有准备的接口').toEqual([]);
  });
}

/** 用真实的语言、主题、提示和侧栏环境渲染页面或组件。width 小于 768 时是手机布局。 */
export function renderPage(page: ReactNode, { path = '/', width = DESKTOP }: { path?: string; width?: number } = {}) {
  viewport = width;
  let current = path;
  function Address() {
    const { pathname, search, hash } = useLocation();
    current = pathname + search + hash;
    return null;
  }
  const view = render(
    <MemoryRouter initialEntries={[path]}>
      <I18nProvider>
        <ThemePreferencesProvider>
          <Notifications>
            <TooltipProvider>
              <SidebarProvider>{page}</SidebarProvider>
            </TooltipProvider>
          </Notifications>
        </ThemePreferencesProvider>
      </I18nProvider>
      <Address />
    </MemoryRouter>,
  );
  return {
    ...view,
    /** 当前地址，含查询串和 hash。 */
    address: () => current,
  };
}

/** 打开某一条记录的“更多操作”菜单，点其中一项。 */
export async function chooseFromMenu(name: string, item: string): Promise<void> {
  fireEvent.click(screen.getByRole('button', { name: `更多操作 ${name}` }));
  fireEvent.click(await screen.findByRole('menuitem', { name: item }));
}

/** 在弹出的确认框里点确认按钮，并等确认框关闭。 */
export async function confirmWith(label: string): Promise<void> {
  const dialog = await screen.findByRole('alertdialog');
  fireEvent.click(within(dialog).getByRole('button', { name: label }));
  await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
}

/** 在下拉选择框里选一项。 */
export async function chooseOption(label: string | RegExp, option: string | RegExp): Promise<void> {
  const trigger = screen.getByRole('combobox', { name: label });
  if (trigger instanceof HTMLInputElement) fireEvent.keyDown(trigger, { key: 'ArrowDown' });
  else fireEvent.click(trigger);
  const item = await screen.findByRole('option', { name: option });
  // 只有先按下指针，选项才会响应点击。
  fireEvent.pointerDown(item, { pointerType: 'mouse' });
  fireEvent.click(item);
}
