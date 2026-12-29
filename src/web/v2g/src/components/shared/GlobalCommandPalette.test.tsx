// @vitest-environment jsdom
import { rpc } from '@/testing/routeRpc';
import { useState } from 'react';
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { expect, it, vi } from 'vitest';
import { renderPage, reply, server, setupPageTests } from '@/testing/page';
import { persistAuthSession } from '../../../../authSession';
import { GlobalCommandPalette } from './GlobalCommandPalette';

setupPageTests();

const NOTHING = { sites: [], accounts: [], accountTokens: [], models: [], proxyLogs: [], checkinLogs: [] };
const FOUND = {
  sites: [{ id: 3, name: '晨星', url: 'https://site-3.example.test' }],
  accounts: [
    { id: 7, username: '晨星账号', displayName: null, balance: null, status: 'active', segment: 'session', isOauth: false, site: { name: '晨星' } },
    { id: 8, username: '晨星订阅', displayName: null, balance: null, status: 'active', segment: 'session', isOauth: true, site: { name: '晨星' } },
  ],
  accountTokens: [{ id: 5, accountId: 7, tokenGroup: null, account: { username: null, segment: 'session' }, name: '晨星令牌', site: { name: '晨星' } }],
  models: [{ name: '晨星/model-a', siteCount: 1, accountCount: 1, tokenCount: 1 }],
  proxyLogs: [{ id: 99, status: null, latencyMs: null, modelRequested: '晨星-chat', createdAt: null }],
  checkinLogs: [{ id: 1, accountId: 7, createdAt: null, status: 'success', message: '晨星签到成功', account: { username: '晨星账号' } }],
};
const ROUTES = [
  { id: 21, modelPattern: 'chat-default', displayName: '晨星路由' },
  { id: 22, modelPattern: 'other', displayName: null },
];

function open(refresh = vi.fn()) {
  function Harness() {
    const [shown, setShown] = useState(true);
    return (
      <GlobalCommandPalette
        open={shown}
        onOpenChange={setShown}
        dark={false}
        onToggleDark={() => {}}
        palette="mono"
        onPaletteChange={() => {}}
        onRefresh={refresh}
      />
    );
  }
  return renderPage(<Harness />, { path: '/about' });
}
const type = (value: string) => {
  const input = screen.getByRole('combobox', { name: '搜索页面与操作' });
  fireEvent.change(input, { target: { value } });
  return input;
};
// 浏览器会自动选中第一项，jsdom 里要先按方向键。
const chooseFirst = (input: HTMLElement) => {
  fireEvent.keyDown(input, { key: 'ArrowDown' });
  fireEvent.keyDown(input, { key: 'Enter' });
};
const options = () => screen.queryAllByRole('option').map((option) => option.textContent);

it.each([
  ['添加站点', '/sites?create=1'],
  ['添加连接', '/sites?connect=any'],
  ['添加订阅账号', '/oauth?create=1'],
  ['创建下游密钥', '/downstream-keys?create=1'],
  ['新建路由', '/routes?create=1'],
  ['使用日志', '/logs'],
])('输入“%s”按 Enter 直接打开', async (text, path) => {
  server.on({ 'POST /api/trpc/search': NOTHING, 'GET /api/trpc/routes.choices': rpc([]) });
  const page = open();
  const input = type(text);
  await waitFor(() => expect(options()[0]).toBe(text));
  chooseFirst(input);
  await waitFor(() => expect(page.address()).toBe(path));
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
});

it.each([
  ['晨星站点', '/sites?siteId=3'],
  ['晨星账号晨星连接', '/sites?connection=7'],
  ['晨星订阅晨星订阅账号', '/oauth?edit=8'],
  ['晨星/model-a模型', `/models?inspect=${encodeURIComponent('晨星/model-a')}`],
  ['晨星路由路由', '/routes?edit=21'],
  ['晨星令牌晨星令牌', '/tokens?focusTokenId=5'],
  ['晨星-chat使用日志', '/logs?detail=99'],
  ['晨星签到成功晨星账号签到记录', '/checkin'],
])('搜到的记录“%s”打开 %s', async (text, path) => {
  server.on({ 'POST /api/trpc/search': FOUND, 'GET /api/trpc/routes.choices': rpc(ROUTES) });
  const page = open();
  type('晨星');
  await waitFor(() => expect(options()).toHaveLength(8));
  const option = screen.getAllByRole('option').find((item) => item.textContent === text)!;
  expect(option, options().join(' / ')).toBeTruthy();
  fireEvent.pointerDown(option, { pointerType: 'mouse' });
  fireEvent.click(option);
  await waitFor(() => expect(page.address()).toBe(path));
});

it('连续输入只搜索最后的内容；没有结果时说明', async () => {
  server.on({ 'POST /api/trpc/search': NOTHING, 'GET /api/trpc/routes.choices': rpc(ROUTES) });
  open();
  type('没');
  type('没有');
  type('没有这条记录');
  const dialog = within(screen.getByRole('dialog'));
  expect(dialog.getByText('正在搜索…')).toBeTruthy();
  expect(await dialog.findByText('没有找到匹配结果')).toBeTruthy();
  expect(server.requests('POST /api/trpc/search').map(({ body }) => body)).toEqual([{ query: '没有这条记录', limit: 20 }]);
});

it('保持搜索词切换身份时，立即清除旧结果并重新读取路由候选', async () => {
  server.on({ 'POST /api/trpc/search': FOUND, 'GET /api/trpc/routes.choices': rpc(ROUTES) });
  open();
  type('晨星');
  await waitFor(() => expect(options()).toHaveLength(8));
  server.on({
    'POST /api/trpc/search': NOTHING,
    'GET /api/trpc/routes.choices': rpc([{ id: 31, modelPattern: 'new', displayName: '晨星备用' }]),
  });
  act(() => persistAuthSession(undefined, 'another-session'));
  expect(options()).toEqual([]);
  await waitFor(() => expect(options()).toEqual(['晨星备用路由']));
});

it('搜索繁忙时保留输入并提示重试，不误报没有匹配记录', async () => {
  server.on({ 'POST /api/trpc/search': reply(503, { error: { message: '搜索繁忙，请稍后重试' } }), 'GET /api/trpc/routes.choices': rpc([]) });
  open();
  const input = type('高峰查询');
  expect(await screen.findByText('搜索繁忙，请稍后重试')).toBeTruthy();
  expect(screen.queryByText('没有找到匹配结果')).toBeNull();
  expect(input).toHaveProperty('value', '高峰查询');
  expect(server.requests('POST /api/trpc/search')).toHaveLength(1);
});

it('搜索接口出错时，页面和操作照常可用', async () => {
  server.on({ 'POST /api/trpc/search': reply(500, { message: '数据库忙' }), 'GET /api/trpc/routes.choices': reply(500) });
  const refresh = vi.fn();
  open(refresh);
  const input = type('刷新数据');
  await waitFor(() => expect(server.requests('POST /api/trpc/search')).toHaveLength(1));
  expect(options()).toEqual(['刷新数据']);
  chooseFirst(input);
  await waitFor(() => expect(refresh).toHaveBeenCalledOnce());
});

it.each([
  ['success', 'Check-in successful', 'Check-in successful'],
  ['failed', 'upstream edge proxy rejected handshake', '站点返回了无法识别的错误'],
])('签到记录为 %s 时，说明“%s”显示为“%s”', async (status, message, shown) => {
  server.on({
    'POST /api/trpc/search': { ...NOTHING, checkinLogs: [{ id: 1, accountId: 7, createdAt: null, status, message, account: { username: 'alice' } }] },
    'GET /api/trpc/routes.choices': rpc([]),
  });
  open();
  type('check');
  await waitFor(() => expect(options().some((text) => text?.startsWith(shown))).toBe(true));
});
