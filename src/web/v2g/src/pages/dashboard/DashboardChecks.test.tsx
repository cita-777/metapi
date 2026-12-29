// @vitest-environment jsdom
import { keyError } from '@/testing/keyRpc';
import { rpc } from '@/testing/routeRpc';
import { act, fireEvent, screen, within } from '@testing-library/react';
import { Route, Routes } from 'react-router-dom';
import { beforeEach, expect, it, vi } from 'vitest';
import { invalidateDomains } from '@/app/domainResources';
import { settings } from '@/demo/fixtures/settings';
import { listUsageLogs, usageLog } from '@/demo/fixtures/usage';
import { renderPage, reply, server, setupPageTests, type ServedRequest } from '@/testing/page';
import { account, accountHealth, channel, downstreamKey, route, site } from '@/testing/records';
import { deferred } from '../../../../test-utils/deferred';
import DashboardPage from '../DashboardPage';
import LogsPage from '../LogsPage';

setupPageTests();

const logs = 'POST /api/trpc/usage.page';
const keys = 'GET /api/trpc/downstreamKeys.list';
const routes = 'GET /api/trpc/routes.list';
const empty = listUsageLogs([], {});
const failed = (message: string) => reply(503, { message });
const card = async (name: string) => within(await screen.findByRole('region', { name }));

function insights(estimatedCost: number | null, {
  to = '2026-12-03T00:00:00Z', totalTokens = 30,
}: { to?: string; totalTokens?: number | null } = {}) {
  const from = '2026-12-01T00:00:00Z';
  return ({ query }: ServedRequest) => ({
    generatedAt: to, timezone: 'UTC', scope: query.get('scope'), window: { from, to },
    coverage: { from, to, complete: true, unknownAccessCount: 0, missingUsageCount: 0, reason: [], rowBudget: 20_000 },
    calendar: { projectedThrough: null, complete: true, days: [] },
    samples: [{ ...usageLog('Normal', 0), createdAt: '2026-12-02T23:30:00Z', vendor: 'OpenAI', estimatedCost, totalTokens }],
    scopeCounts: { all: 1, account: 1, oauth: 0, unknown: 0 },
  });
}

beforeEach(() => {
  server.on({
    'GET /api/trpc/dashboard.routing': insights(0),
    'GET /api/trpc/dashboard.resources': { totalModels: 1, siteModelCounts: {}, totalRoutes: 1, readyRoutes: 1, hasCalls: true },
    'GET /api/accounts': { accounts: [account(), account({ id: 2, oauthProvider: 'codex' })] },
    'GET /api/sites': [site()],
    [keys]: [],
    [logs]: empty,
  });
});

it('用完 1 次的密钥只给出一个提高到 2 次的选项，提交相同的整数', async () => {
  server.on({
    [keys]: [downstreamKey({ maxRequests: 1, usedRequests: 1 })],
    'POST /api/trpc/downstreamKeys.edit': downstreamKey({ id: 1 }),
  });
  renderPage(<DashboardPage />);
  const list = await card('需要处理');
  fireEvent.click(await list.findByRole('button', { name: '提高次数' }));
  fireEvent.click(await screen.findByRole('menuitem', { name: '提高到 2 次' }));
  await vi.waitFor(() => expect(server.requests('POST /api/trpc/downstreamKeys.edit')[0]?.body).toEqual({ id: 1, patch: { maxRequests: 2 } }));
});

it('插座弹层里的链接正好落在连线上时，只打开链接指定的路由', async () => {
  const call = { ...usageLog('Normal', 0), modelRequested: 'chat' };
  server.on({ [logs]: listUsageLogs([call], {}) });
  const page = renderPage(<DashboardPage />);
  const board = await card('总机');
  fireEvent.click(await board.findByRole('button', { name: 'chat，1 次请求' }));
  const link = await screen.findByRole('link', { name: '查看路由' });
  // 单条连线穿过画布中线，先移到链接上，再原地点击。
  const point = { clientX: 250, clientY: 100 };
  fireEvent.pointerMove(link, point);
  fireEvent.click(link, point);
  expect(page.address()).toBe('/routes?model=chat');
});

it('总机按日志原始状态计数，能配对的失败记录也不计入换过通道', async () => {
  const first = { ...usageLog('Normal', 4), status: 'failed', id: 1, channelId: 1, createdAt: '2026-12-02T23:30:00Z' };
  const next = { ...first, id: 2, channelId: 2, retryCount: 1, status: 'success', createdAt: '2026-12-02T23:30:02Z' };
  const retried = { ...first, id: 3, status: 'retried', modelRequested: 'other' };
  server.on({ [logs]: listUsageLogs([retried, next, first], {}, Date.parse(next.createdAt)) });
  const page = renderPage(<DashboardPage />);
  const board = await card('总机');
  expect((await board.findByRole('link', { name: /^失败\s*1$/ })).getAttribute('href')).toBe('/logs?status=failed');
  fireEvent.click(board.getByRole('link', { name: /^换过通道\s*1$/ }));
  expect(page.address()).toBe('/logs?status=retried');
});

it('有调用且费用均为 0 时仍显示整天的趋势和零峰值', async () => {
  renderPage(<DashboardPage />);
  const trend = await card('24h 趋势');
  expect(trend.getByText('最高 $0.00')).toBeTruthy();
  const chart = trend.getByRole('group', { name: '近 24 小时每小时消耗' });
  expect(within(chart).getAllByRole('button')).toHaveLength(24);
});

it.each(['all', 'oauth', 'account'] as const)('%s 总机和小时柱保留渠道，日志查询保留精确的小时起止', async (scope) => {
  const from = '2026-12-02T22:34:45.678Z';
  const to = '2026-12-02T23:34:45.678Z';
  const access = scope === 'all' ? null : scope;
  server.on({
    'GET /api/trpc/dashboard.routing': insights(1, { to }),
    [logs]: listUsageLogs([usageLog('Normal', 0)], {}),
  });
  const page = renderPage(
    <Routes>
      <Route path="/" element={<DashboardPage />} />
      <Route path="/logs" element={<LogsPage />} />
    </Routes>,
    { path: `/?scope=${scope}` },
  );
  const board = await card('总机');
  const link = await board.findByRole('link', { name: /^成功\s*1$/ });
  expect(link.getAttribute('href')).toBe(access ? `/logs?status=success&access=${access}` : '/logs?status=success');
  const trend = await card('24h 趋势');
  const chart = trend.getByRole('group', { name: '近 24 小时每小时消耗' });
  server.on({
    [logs]: empty,
    'GET /api/trpc/usage.clients': [],
    'GET /api/trpc/settings.read': settings,
    'GET /api/trpc/usage.traces': empty,
  });
  fireEvent.click(within(chart).getAllByRole('button').at(-1)!);
  const target = new URL(page.address(), 'http://localhost');
  expect(target.pathname).toBe('/logs');
  expect(target.searchParams.get('access')).toBe(access);
  expect(target.searchParams.get('from')).toBe(from);
  expect(target.searchParams.get('to')).toBe(to);
  await vi.waitFor(() => {
    const request = server.requests(logs).find(({ query }) => query.get('status') === 'all');
    expect(request?.query.get('from')).toBe(from);
    expect(request?.query.get('to')).toBe(to);
    expect(request?.query.get('accessType')).toBe(access);
  });
});

it('有调用但费用缺失时提示没有费用记录，不以空闲时段的 0 作为调用费用', async () => {
  server.on({ 'GET /api/trpc/dashboard.routing': insights(null) });
  renderPage(<DashboardPage />);
  const trend = await card('24h 趋势');
  expect(trend.getByText('近 24 小时的调用没有费用记录')).toBeTruthy();
  expect(trend.queryByRole('group', { name: '近 24 小时每小时消耗' })).toBeNull();
});

it('有费用但缺少 Token 时，切换指标后提示没有 Token 记录', async () => {
  server.on({ 'GET /api/trpc/dashboard.routing': insights(1, { totalTokens: null }) });
  renderPage(<DashboardPage />);
  const trend = await card('24h 趋势');
  expect(trend.getByRole('group', { name: '近 24 小时每小时消耗' })).toBeTruthy();
  fireEvent.click(trend.getByRole('button', { name: 'Token' }));
  expect(trend.getByText('近 24 小时的调用没有 Token 记录')).toBeTruthy();
  expect(trend.queryByText('近 24 小时的调用没有费用记录')).toBeNull();
});

it.each([
  { proxyOnly: true, path: 'POST /api/trpc/accounts.refreshCoverage', reason: '读取模型失败' },
  { proxyOnly: false, path: 'POST /api/trpc/accounts.refreshHealth', reason: '检测未通过' },
])('$path 在成功回执内报告失败时刷新连接，保留行内原因和重试', async ({ proxyOnly, path, reason }) => {
  const broken = account({
    credentialMode: proxyOnly ? 'apikey' : 'session',
    capabilities: { canCheckin: false, canRefreshBalance: false, proxyOnly },
    runtimeHealth: { state: 'unhealthy', reason: '站点不可用', checkedAt: null },
  });
  server.on({
    'GET /api/accounts': { accounts: [broken] },
    [path]: proxyOnly
      ? { success: true, result: { accountId: 1, status: 'failed', errorMessage: reason } }
      : accountHealth({ accountId: 1, status: 'failed', message: reason }),
  });
  renderPage(<DashboardPage />);
  const list = await card('需要处理');
  fireEvent.click(await list.findByRole('button', { name: '重新检测' }));
  const alert = await list.findByRole('alert');
  expect(alert.textContent).toContain(reason);
  expect(server.requests('GET /api/accounts')).toHaveLength(2);

  const success = { accountId: 1, status: 'success' };
  server.on({ [path]: proxyOnly ? { success: true, result: success } : accountHealth({ ...success, message: "检测完成" }) });
  fireEvent.click(within(alert).getByRole('button', { name: '重试' }));
  await vi.waitFor(() => expect(server.requests('GET /api/accounts')).toHaveLength(3));
  expect(server.requests(path)).toHaveLength(2);
  expect(list.queryByRole('alert')).toBeNull();
});

it('检测成功后概况读取失败，保留错误和重试，允许再次检测连接', async () => {
  const path = 'POST /api/trpc/accounts.refreshCoverage';
  const checkResult = deferred<{ success: boolean; result: { accountId: number; status: string } }>();
  const broken = account({ runtimeHealth: { state: 'unhealthy', reason: '站点不可用', checkedAt: null } });
  server.on({
    'GET /api/accounts': { accounts: [broken] },
    [path]: () => checkResult.promise,
  });
  renderPage(<DashboardPage />);
  const list = await card('需要处理');
  const check = await list.findByRole('button', { name: '重新检测' });
  fireEvent.click(check);
  // 其他刷新先失败了，正在执行的检测仍然要等。
  server.on({ 'GET /api/accounts': failed('上次读取失败') });
  act(() => invalidateDomains(['accounts']));
  expect((await screen.findByRole('alert')).textContent).toContain('上次读取失败');
  expect(list.getByRole('button', { name: '正在检测' })).toHaveProperty('disabled', true);
  const refresh = deferred<Response>();
  server.on({ 'GET /api/accounts': () => refresh.promise });
  await act(async () => checkResult.resolve({ success: true, result: { accountId: 1, status: 'success' } }));
  await vi.waitFor(() => expect(server.requests('GET /api/accounts')).toHaveLength(3));
  expect(list.getByRole('button', { name: '正在检测' })).toHaveProperty('disabled', true);
  await act(async () => refresh.resolve(failed('连接列表没有更新')));
  const alert = await screen.findByRole('alert');
  expect(alert.textContent).toContain('连接列表没有更新');
  expect(within(alert).getByRole('button', { name: '重试' })).toBeTruthy();
  expect(await list.findByRole('button', { name: '重新检测' })).toHaveProperty('disabled', false);
});

it('提高密钥次数后核对失败，等概况也读完才结束忙碌，重读时不再锁住按钮', async () => {
  const item = downstreamKey({ maxRequests: 1, usedRequests: 1 });
  server.on({
    [keys]: [item],
    'POST /api/trpc/downstreamKeys.edit': downstreamKey({ id: 1 }),
  });
  renderPage(<DashboardPage />);
  const list = await card('需要处理');
  fireEvent.click(await list.findByRole('button', { name: '提高次数' }));
  const refresh = deferred<Response>();
  server.on({ [keys]: keyError(502, '密钥没有更新'), 'GET /api/accounts': () => refresh.promise });
  fireEvent.click(await screen.findByRole('menuitem', { name: '提高到 2 次' }));
  const alert = await list.findByRole('alert');
  expect(alert.textContent).toContain('密钥没有更新');
  const action = list.getByRole('button', { name: '提高次数' });
  expect(action).toHaveProperty('disabled', true);
  await act(async () => refresh.resolve(failed('连接列表没有更新')));
  await vi.waitFor(() => expect(action).toHaveProperty('disabled', false));
  const retry = deferred<Response>();
  server.on({ [keys]: () => retry.promise });
  fireEvent.click(within(alert).getByRole('button', { name: '重试' }));
  expect(action).toHaveProperty('disabled', false);
  await act(async () => retry.resolve(keyError(502, '密钥仍未更新')));
  expect((await list.findByRole('alert')).textContent).toContain('密钥仍未更新');
});

it('密钥和失败记录都没有读到时不报平稳，一次重试只重读这两项', async () => {
  server.on({
    [keys]: keyError(502, '密钥暂时不可用'),
    [logs]: ({ query }: ServedRequest) => query.has('status') ? failed('失败记录暂时不可用') : empty,
  });
  renderPage(<DashboardPage />);
  const list = await card('需要处理');
  const alert = await list.findByRole('alert');
  expect(alert.textContent).toContain('未能核对待处理事项');
  expect(screen.queryByText('运行平稳')).toBeNull();
  const pi = screen.getByRole('button', { name: '和 π 打个招呼' });
  expect(pi.querySelector('[data-pi-state]')?.getAttribute('data-pi-state')).toBe('unknown');
  fireEvent.click(pi);
  expect(within(pi).getByText('1 条路由可用')).toBeTruthy();
  expect(within(pi).queryByText(/畅通/)).toBeNull();

  server.on({ [keys]: [], [logs]: empty });
  fireEvent.click(within(alert).getByRole('button', { name: '重试' }));
  expect(await screen.findByText('运行平稳')).toBeTruthy();
  fireEvent.click(pi);
  expect(within(pi).getByText('1 条路由畅通！')).toBeTruthy();
  expect(list.queryByRole('alert')).toBeNull();
  expect(server.requests(keys)).toHaveLength(2);
  expect(server.requests(logs).filter(({ query }) => query.get('status') === 'failed')).toHaveLength(2);
  expect(server.requests(logs).filter(({ query }) => !query.has('status'))).toHaveLength(1);
  expect(server.requests(routes)).toHaveLength(0);
});

function noChannelLogs({ query }: ServedRequest) {
  const row = { ...usageLog('Normal', 4), status: 'failed', accountId: null, channelId: null, modelRequested: 'chat' };
  return query.has('status') ? listUsageLogs([row, { ...row, id: 6 }], {}) : empty;
}

it('有无通道记录时必须读到完整路由，读取失败不能误报没有路由或运行平稳', async () => {
  server.on({
    [logs]: noChannelLogs,
    [routes]: failed('路由暂时不可用'),
  });
  renderPage(<DashboardPage />);
  const list = await card('需要处理');
  expect((await list.findByRole('alert')).textContent).toContain('路由暂时不可用');
  expect(list.queryByText('没有路由')).toBeNull();
  expect(screen.queryByText('运行平稳')).toBeNull();

  server.on({ [routes]: rpc([route({ modelPattern: 'chat' })]) });
  fireEvent.click(list.getByRole('button', { name: '重试' }));
  expect(await screen.findByText('运行平稳')).toBeTruthy();
  expect(server.requests(routes)).toHaveLength(2);
  expect(server.requests(logs)).toHaveLength(2);
});

it.each(['账号', '站点'])('路由和通道都启用但所属%s已停用时，仍保留模型告警', async (disabled) => {
  const connection = account({ status: disabled === '账号' ? 'disabled' : 'active' });
  const source = channel({ site: { ...channel().site, status: disabled === '站点' ? 'disabled' : 'active' } });
  server.on({
    'GET /api/accounts': { accounts: [connection] },
    [logs]: noChannelLogs,
    [routes]: rpc([route({ modelPattern: 'chat', channels: [source] })]),
  });
  renderPage(<DashboardPage />);
  const list = await card('需要处理');
  expect(await list.findByText('路由里没有可用的通道')).toBeTruthy();
  expect(list.getByRole('link', { name: /模型.*chat/ }).getAttribute('href')).toBe('/routes?edit=1');
  expect(screen.queryByText('运行平稳')).toBeNull();
});

it('单独看 OAuth 只依赖本渠道的最近调用，切换时保留总机，失败后清掉旧记录并允许重试', async () => {
  server.on({ [keys]: keyError(502, '密钥暂时不可用'), [logs]: listUsageLogs([usageLog('Normal', 0)], {}) });
  renderPage(<DashboardPage />);
  const board = await card('总机');
  expect(await board.findByText('最近 1 次请求')).toBeTruthy();
  let finish: (() => void) | undefined;
  server.on({
    [logs]: () => new Promise((resolve) => { finish = () => resolve(failed('最近调用暂时不可用')); }),
  });
  fireEvent.click(screen.getByRole('tab', { name: 'OAuth' }));
  await vi.waitFor(() => expect(server.requests(logs).at(-1)?.query.get('accessType')).toBe('oauth'));
  expect(board.getByText('最近 1 次请求')).toBeTruthy();
  expect(screen.queryByText('运行平稳')).toBeNull();
  await vi.waitFor(() => expect(finish).toBeDefined());
  await act(async () => finish!());
  expect((await board.findByRole('alert')).textContent).toContain('最近调用暂时不可用');
  expect(board.queryByText('最近 1 次请求')).toBeNull();
  expect(screen.queryByText('运行平稳')).toBeNull();
  const list = await card('需要处理');
  expect(list.getByRole('alert').textContent).toContain('最近调用暂时不可用');

  server.on({ [logs]: empty });
  fireEvent.click(board.getByRole('button', { name: '重试' }));
  expect(board.queryByText('最近 1 次请求')).toBeNull();
  expect(await board.findByText('还没有请求')).toBeTruthy();
  expect(await screen.findByText('运行平稳')).toBeTruthy();
  expect(list.queryByRole('alert')).toBeNull();
  expect(server.requests(keys)).toHaveLength(1);
  expect(server.requests(logs).filter(({ query }) => query.get('accessType') === 'oauth')).toHaveLength(2);
});

it('同渠道后台刷新失败时保留总机记录，重新核对成功前不宣告平稳', async () => {
  server.on({ [logs]: listUsageLogs([usageLog('Normal', 0)], {}) });
  renderPage(<DashboardPage />);
  const board = await card('总机');
  expect(await screen.findByText('运行平稳')).toBeTruthy();
  server.on({ [logs]: ({ query }: ServedRequest) => query.has('status') ? empty : failed('最近调用没有更新') });
  act(() => invalidateDomains(['usage']));
  const list = await card('需要处理');
  expect((await list.findByRole('alert')).textContent).toContain('最近调用没有更新');
  expect(board.getByText('最近 1 次请求')).toBeTruthy();
  expect(screen.queryByText('运行平稳')).toBeNull();
  const pi = board.getByRole('button', { name: '和 π 打个招呼' });
  expect(pi.querySelector('[data-pi-state]')?.getAttribute('data-pi-state')).toBe('unknown');
  fireEvent.click(pi);
  expect(within(pi).getByText('1 条路由可用')).toBeTruthy();

  // 下一次后台刷新会先清空错误，此时仍然只有上次失败时的缓存。
  let finish: (() => void) | undefined;
  server.on({
    [logs]: ({ query }: ServedRequest) => query.has('status') ? empty
      : new Promise((resolve) => { finish = () => resolve(failed('最近调用仍未更新')); }),
  });
  act(() => invalidateDomains(['usage']));
  expect(screen.queryByText('运行平稳')).toBeNull();
  await vi.waitFor(() => expect(finish).toBeDefined());
  await act(async () => finish!());
  expect((await list.findByRole('alert')).textContent).toContain('最近调用仍未更新');

  server.on({ [logs]: empty });
  fireEvent.click(list.getByRole('button', { name: '重试' }));
  expect(screen.queryByText('运行平稳')).toBeNull();
  expect(await board.findByText('还没有请求')).toBeTruthy();
  expect(await screen.findByText('运行平稳')).toBeTruthy();
});
