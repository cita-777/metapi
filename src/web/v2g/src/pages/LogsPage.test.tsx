// @vitest-environment jsdom
import { parseProxyLogMetadata } from '../../../../shared/proxyLogMeta.js';
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { Link, Route, Routes } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { invalidateDomains } from '@/app/domainResources';
import { toast } from '@/components/ui/toast';
import { listUsageLogs } from '@/demo/fixtures/usage';
import { settings } from '@/demo/fixtures/settings';
import { chooseOption, renderPage, reply, server, setupPageTests } from '@/testing/page';
import { account, downstreamKey, site } from '@/testing/records';
import { api, type InsightLog, type InsightLogsResponse } from '../../../api';
import { persistAuthSession } from '../../../authSession';
import { deferred } from '../../../test-utils/deferred';
import LogsPage from './LogsPage';
import { KeyStats } from './management/KeyStats';
import { Streak } from './proxy-logs/Streak';

setupPageTests();

const LIST = 'POST /api/trpc/usage.page';

function log(value: Partial<InsightLog> = {}): InsightLog {
  return {
    id: 1,
    createdAt: '2026-01-02T03:04:05.000Z',
    routeId: 1,
    channelId: 1,
    accountId: 1,
    downstreamApiKeyId: 1,
    modelRequested: 'gpt-test',
    modelActual: 'gpt-test',
    status: 'success',
    httpStatus: 200,
    latencyMs: 1200,
    firstByteLatencyMs: 300,
    isStream: true,
    promptTokens: 100,
    completionTokens: 20,
    totalTokens: 120,
    estimatedCost: 0.5,
    retryCount: 0,
    accessType: 'account',
    terminationReason: 'completed',
    siteId: 1,
    siteName: '甲站',
    platform: 'new-api',
    username: 'user-1',
    errorMessage: null,
    usageSource: 'upstream',
    clientFamily: 'codex',
    ...value,
  };
}

function page(items: InsightLog[], summary: Partial<InsightLogsResponse['summary']> = {}): InsightLogsResponse {
  const result = listUsageLogs(items, { limit: 100 }, Date.parse('2026-12-30T00:00:00Z'));
  const total = summary.totalCount ?? items.length;
  const unknownTokenCount = total - result.summary.tokenSamples;
  const unknownCostCount = total - result.summary.costSamples;
  const { successCount, failedCount, retriedCount, clientAbortCount } = { ...result.statusCounts, ...summary };
  return { ...result, items, total, statusCounts: { successCount, failedCount, retriedCount, clientAbortCount }, summary: {
    ...result.summary, unknownTokenCount, unknownCostCount,
    totalTokens: unknownTokenCount ? null : result.summary.knownTokens,
    estimatedCost: unknownCostCount ? null : result.summary.knownCostUsd, ...summary,
  } };
}

function serve(respond: InsightLogsResponse | ((query: URLSearchParams) => InsightLogsResponse | Promise<InsightLogsResponse | Response>)) {
  server.on({
    [LIST]: async ({ query, body }: { query: URLSearchParams; body: { limit: number; offset: number } }) => {
      const result = typeof respond === 'function' ? await respond(query) : respond;
      if (result instanceof Response) return result;
      const { limit, offset, ...filter } = body;
      return { ...result, limit, offset, snapshot: { ...result.snapshot, ...filter } };
    },
    'GET /api/trpc/usage.clients': [{ key: 'codex', label: 'Codex' }, { key: 'claude_code', label: 'Claude Code' }],
    'GET /api/accounts': { generatedAt: '2026-01-01T00:00:00Z', accounts: [account({ id: 1, displayName: '主账号' }), account({ id: 2, displayName: '备用' })] },
    'GET /api/sites': [site({ id: 1, name: '甲站' }), site({ id: 2, name: '旧站', accountCount: 0 })],
    'GET /api/trpc/downstreamKeys.list': [downstreamKey({ id: 1, name: '命令行' })],
    'GET /api/trpc/settings.read': settings,
    'GET /api/trpc/usage.traces': { items: [], total: 0 },
  });
}

/** 最近一次读取日志列表的条件，不含读取筛选项的请求。 */
const lastQuery = () =>
  Object.fromEntries(server.requests(LIST).at(-1)!.query);
const list = () => screen.findByRole('list');
const paging = () => within(screen.getByRole('navigation', { name: '分页' }));
const filterGroup = (name: string) => screen.findByRole('group', { name });

const many = Array.from({ length: 6 }, (_, index) => log({ id: index + 1, downstreamApiKeyId: index === 0 ? 5 : 1 }));

describe('从图表打开使用日志', () => {
  afterEach(() => vi.unstubAllEnvs());

  const hours = [
    ['America/New_York', '2026-11-01T05:00:00.000Z', '2026-11-01T06:00:00.000Z'],
    ['Asia/Kolkata', '2026-01-10T04:30:00.000Z', '2026-01-10T05:30:00.000Z'],
  ] as const;

  it.each(hours)('%s 密钥小时柱从图表到日志请求保留整桶和密钥编号', async (zone, from, to) => {
    vi.stubEnv('TZ', zone);
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(Date.parse(to) + 1_800_000);
    // 会话也用图表的时钟计算过期时间。
    persistAuthSession(undefined, 'trend-test');
    serve(page([3, 2, 1].map(id => log({ id, createdAt: from }))));
    server.on({
      'GET /api/trpc/downstreamKeys.trend': {
        id: 1, range: '24h', bucketSeconds: 3600, timeZone: 'UTC', usageUnavailable: false,
        buckets: [{ startUtc: from, totalRequests: 3, successRequests: 3, failedRequests: 0, successRate: 100, totalTokens: 90, totalCost: 1, unknownTokensRequests: 0, unknownCostRequests: 0 }],
      },
    });
    const view = renderPage(
      <Routes>
        <Route path="/" element={<KeyStats id={1} />} />
        <Route path="/logs" element={<LogsPage />} />
      </Routes>,
    );
    fireEvent.click(await screen.findByRole('button', { name: /，3 次请求$/ }));
    await list();
    const requestedZone = server.requests('GET /api/trpc/downstreamKeys.trend')[0]?.query.get('timeZone');
    expect(requestedZone).toBe(new Intl.DateTimeFormat('en', { timeZone: zone }).resolvedOptions().timeZone);
    const url = new URL(view.address(), 'http://localhost');
    expect(Object.fromEntries(url.searchParams)).toEqual({ keyId: '1', from, to });
    expect(lastQuery()).toMatchObject({ downstreamApiKeyId: '1', from, to });
  });

  it.each(hours)('%s 直接确认图表链接的结束时间，保留原来的绝对时刻', async (zone, from, to) => {
    vi.stubEnv('TZ', zone);
    serve(page([log({ createdAt: from })]));
    const path = `/logs?${new URLSearchParams({ keyId: '1', from, to })}`;
    const view = renderPage(<LogsPage />, { path });
    await list();
    expect(lastQuery()).toMatchObject({ downstreamApiKeyId: '1', from, to });
    // 回拨后的第二个 01:00 不能退回第一个 01:00。
    fireEvent.click(screen.getByRole('button', { name: '筛选' }));
    const time = within(await filterGroup('时间'));
    fireEvent.click(time.getByRole('button', { name: '结束时间（不含）' }));
    const end = within(await screen.findByRole('dialog', { name: '结束时间（不含）' }));
    await act(async () => { fireEvent.click(end.getByRole('button', { name: '应用' })); });
    expect(view.address()).toBe(path);
    expect(lastQuery()).toMatchObject({ downstreamApiKeyId: '1', from, to });
  });

  it('打开时间选择器显示本地时间，确认修改后只改变编辑过的端点', async () => {
    vi.stubEnv('TZ', 'Asia/Kolkata');
    const from = '2026-11-01T23:34:45.321Z';
    const to = '2026-11-02T00:34:45.321Z';
    serve(page([log({ createdAt: '2026-11-02T00:00:00.000Z' })]));
    const view = renderPage(<LogsPage />, { path: `/logs?${new URLSearchParams({ from, to })}` });
    await list();
    expect(lastQuery()).toMatchObject({ from, to });
    expect(screen.getByText('2026-11-02 05:04:45.321 – 2026-11-02 06:04:45.321')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: '筛选' }));
    const picker = within(await filterGroup('时间')).getByRole('button', { name: '起始时间' });
    expect(picker.textContent).toContain('2026-11-02 05:04:45.321');
    fireEvent.click(picker);
    const start = within(await screen.findByRole('dialog', { name: '起始时间' }));
    const field = start.getByRole('textbox', { name: '起始时间' });
    expect((field as HTMLInputElement).value).toBe('2026-11-02 05:04');
    expect(lastQuery()).toMatchObject({ from, to });
    fireEvent.change(field, { target: { value: '2026-11-02 05:06' } });
    fireEvent.click(start.getByRole('button', { name: '应用' }));
    await waitFor(() => expect(lastQuery()).toMatchObject({ from: '2026-11-01T23:36:00.000Z', to }));
    expect(new URL(view.address(), 'http://localhost').searchParams.get('from')).toBe('2026-11-02T05:06');
  });
});

describe('使用日志', () => {
  it('地址里的条件全部发给服务器，时间换成 UTC', async () => {
    serve(page(many));
    renderPage(<LogsPage />, {
      path: '/logs?status=failed&accountId=2&siteId=3&access=oauth&keyId=5&client=codex&from=2026-01-02T08:00&to=2026-01-03T08:00&q=gpt',
    });
    await screen.findAllByRole('listitem');
    expect(lastQuery()).toMatchObject({
      status: 'failed',
      accountId: '2',
      siteId: '3',
      accessType: 'oauth',
      downstreamApiKeyId: '5',
      clientFamily: 'codex',
      search: 'gpt',
      from: new Date('2026-01-02T08:00').toISOString(),
      to: new Date('2026-01-03T08:00').toISOString(),
    });
  });

  it('地址里不认识的条件不发给服务器', async () => {
    serve(page(many));
    renderPage(<LogsPage />, { path: '/logs?status=other&accountId=-1&siteId=abc&access=x&keyId=0&from=2026-02-30T00:00' });
    await screen.findAllByRole('listitem');
    const query = lastQuery();
    expect(query.status).toBe('all');
    for (const name of ['accountId', 'siteId', 'accessType', 'downstreamApiKeyId', 'from']) expect(query).not.toHaveProperty(name);
  });

  it('密钥和客户端按名称选择，写进地址；已删除的密钥写编号', async () => {
    serve(page(many));
    const view = renderPage(<LogsPage />, { path: '/logs' });
    await list();
    fireEvent.click(await screen.findByRole('button', { name: '筛选' }));
    const keys = await filterGroup('下游密钥');
    expect(within(keys).getByRole('button', { name: '命令行' })).toBeTruthy();
    fireEvent.click(within(keys).getByRole('button', { name: '已删除的密钥 #5' }));
    const clients = await filterGroup('客户端');
    // 只有协议类的客户端能筛选。
    expect(within(clients).getAllByRole('button').map((button) => button.textContent)).toEqual(['Codex', 'Claude Code']);
    fireEvent.click(within(clients).getByRole('button', { name: 'Codex' }));
    await waitFor(() => expect(lastQuery()).toMatchObject({ downstreamApiKeyId: '5', clientFamily: 'codex' }));
    expect(view.address()).toBe('/logs?keyId=5&client=codex');
    fireEvent.click(screen.getByRole('button', { name: '清除下游密钥筛选', hidden: true }));
    await waitFor(() => expect(lastQuery()).not.toHaveProperty('downstreamApiKeyId'));
    expect(view.address()).toContain('client=codex');
  });

  it('没有匹配的日志时，一次清除搜索词和全部条件', async () => {
    serve((query) => (query.get('search') ? page([]) : page(many)));
    const view = renderPage(<LogsPage />, { path: '/logs?q=nothing&status=failed&keyId=1' });
    fireEvent.click(await screen.findByRole('button', { name: '清除筛选' }));
    expect(await screen.findAllByRole('listitem')).toHaveLength(6);
    expect(view.address()).toBe('/logs');
    expect(lastQuery()).toMatchObject({ status: 'all' });
  });

  it('翻页后换条件会回到第一页', async () => {
    serve(page(many, { totalCount: 120, successCount: 100, failedCount: 20 }));
    renderPage(<LogsPage />);
    await list();
    fireEvent.click(paging().getByRole('button', { name: '下一页' }));
    await waitFor(() => expect(lastQuery()).toMatchObject({ offset: '50', maxId: '6', to: page(many).snapshot.to }));
    fireEvent.click(screen.getByRole('button', { name: /^失败/ }));
    await waitFor(() => expect(lastQuery()).toMatchObject({ status: 'failed', offset: '0' }));
    expect(lastQuery()).not.toHaveProperty('maxId');
  });

  it.each(['未完成', '失败'])('第二页请求%s时返回第一页，列表、计数和导出仍沿用原快照', async (state) => {
    const pending = deferred<InsightLogsResponse | Response>();
    const first = page([log({ id: 51, modelRequested: 'first-model' })], { totalCount: 51, successCount: 51 });
    let latest = first;
    serve(query => {
      if (query.get('offset') === '50') return pending.promise;
      return query.has('maxId') ? first : latest;
    });
    serveExport(first.total);
    renderPage(<><Link to="/logs">日志首页</Link><LogsPage /></>, { path: '/logs' });
    await list();
    await chooseOption('自动刷新', '不自动刷新');
    fireEvent.click(paging().getByRole('button', { name: '下一页' }));
    const snapshot = { maxId: '51', to: first.snapshot.to };
    await waitFor(() => expect(lastQuery()).toMatchObject({ ...snapshot, offset: '50' }));
    latest = page([log({ id: 52, modelRequested: 'new-model' })], { totalCount: 52, successCount: 52 });
    if (state === '失败') {
      await act(async () => pending.resolve(reply(503)));
      await screen.findByRole('alert');
      // 读取失败时列表和分页栏都收起，从导航回到日志首页。
      fireEvent.click(screen.getByRole('link', { name: '日志首页' }));
    } else {
      fireEvent.click(paging().getByRole('button', { name: '上一页' }));
    }
    const download = await screen.findByRole('button', { name: '导出当前结果' });
    expect(lastQuery()).toMatchObject({ ...snapshot, offset: '0' });
    if (state === '未完成') {
      await act(async () => pending.resolve(page([log({ modelRequested: 'late-model' })])));
    }
    expect(screen.getByRole('listitem').textContent).toContain('first-model');
    expect(screen.getByRole('button', { name: /^成功/ }).textContent).toContain('51');
    fireEvent.click(download);
    expect(await screen.findByText('已导出 51 条日志')).toBeTruthy();
    expect(server.requests('POST /api/trpc/usage.export')[0]!.body).toMatchObject({ maxId: 51, to: first.snapshot.to });
    expect(server.requests(LIST)).toHaveLength(3);

    act(() => invalidateDomains(['usage']));
    expect(await screen.findByText('new-model')).toBeTruthy();
    expect(lastQuery()).not.toHaveProperty('to');
    expect(lastQuery()).not.toHaveProperty('maxId');
  });

  it.each(['重试', '主动刷新', '自动刷新'])('翻页失败后%s也失败，再点重试沿用对应的查询范围，列表和导出一致', async (action) => {
    vi.useFakeTimers();
    // 期间多了一条日志，重新取数会把原第一页末尾的记录挤到第二页。
    const records = Array.from({ length: 52 }, (_, i) => log({ id: 152 - i, modelRequested: `model-${152 - i}` }));
    const now = Date.parse('2026-12-30T00:00:00Z');
    const first = listUsageLogs(records.slice(1), { limit: 50 }, now);
    const expected = action === '重试' ? first : listUsageLogs(records, { limit: 50 }, now + 1000);
    let failures = 2;
    serve(async query => {
      const offset = Number(query.get('offset'));
      if (offset && failures-- > 0) return reply(503);
      const result = !offset && !query.has('maxId') ? first : listUsageLogs(records, {
        limit: 50, offset, maxId: Number(query.get('maxId')) || undefined, to: query.get('to') ?? undefined,
      }, now + 1000);
      // 快照、总数和翻页按完整日志计算，第一页只渲染可能被挤到下一页的末条记录。
      return offset ? result : { ...result, items: result.items.slice(-1) };
    });
    serveExport(expected.total);
    await act(async () => { renderPage(<LogsPage />); });
    expect(screen.getAllByRole('listitem').at(-1)?.textContent).toContain('model-102');
    await act(async () => { fireEvent.click(paging().getByRole('button', { name: '下一页' })); });
    expect(lastQuery()).toMatchObject({ offset: '50', maxId: '151', to: first.snapshot.to });
    const retry = () => fireEvent.click(within(screen.getByRole('alert')).getByRole('button', { name: '重试' }));
    await act(async () => {
      if (action === '重试') retry();
      else if (action === '主动刷新') invalidateDomains(['usage']);
      else await vi.advanceTimersByTimeAsync(30_000);
    });
    await act(async () => { retry(); });
    const requests = server.requests(LIST);
    expect(requests).toHaveLength(4);
    for (const { body } of requests.slice(2)) {
      expect(body).toMatchObject({ limit: 50, offset: 50 });
      if (action === '重试') expect(body).toEqual(requests[1]!.body);
      else {
        expect(body).not.toHaveProperty('maxId');
        expect(body).not.toHaveProperty('to');
      }
    }
    const models = screen.getAllByRole('listitem').map(row => within(row).getByText(/^model-/).textContent);
    expect(models).toEqual(action === '重试' ? ['model-101'] : ['model-102', 'model-101']);
    expect(screen.getByRole('button', { name: /^成功/ }).textContent).toContain(String(expected.total));
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: '导出当前结果' })); });
    const { maxId, to } = expected.snapshot;
    expect(server.requests('POST /api/trpc/usage.export')[0]!.body).toMatchObject({ maxId, to });
    await act(async () => { fireEvent.click(paging().getByRole('button', { name: '上一页' })); });
    expect(lastQuery()).toMatchObject({ offset: '0', maxId: String(maxId), to });
    expect(server.requests(LIST)).toHaveLength(5);
  });

  it('分段写着数量，没有的结果不显示', async () => {
    serve(page(many, { totalCount: 9, successCount: 6, failedCount: 3 }));
    renderPage(<LogsPage />);
    await list();
    expect(screen.getByRole('button', { name: /失败/ }).textContent).toContain('3');
    expect(screen.queryByRole('button', { name: /换过通道/ })).toBeNull();
    expect(screen.queryByRole('button', { name: /客户端断开/ })).toBeNull();
  });

  it('每次切换只读一页，迟到的结果不能替换新列表或状态计数', async () => {
    const pending = deferred<InsightLogsResponse>();
    const failure = log({ id: 7, status: 'failed', terminationReason: 'client_abort', modelRequested: 'stopped-model' });
    const initial = [...many, failure];
    const current = [...initial, log({ id: 8 }), log({ id: 9, status: 'failed' })];
    serve(query => {
      if (query.get('status') === 'failed') return pending.promise;
      if (query.has('terminationReason')) return listUsageLogs(current, { terminationReason: 'client_abort' });
      return page(initial);
    });
    renderPage(<LogsPage />);
    await list();
    fireEvent.click(screen.getByRole('button', { name: /^失败/ }));
    await waitFor(() => expect(lastQuery()).toMatchObject({ status: 'failed' }));
    fireEvent.click(screen.getByRole('button', { name: /^客户端断开/ }));
    await waitFor(() => expect(screen.getAllByRole('listitem')).toHaveLength(1));
    expect(lastQuery()).toMatchObject({ terminationReason: 'client_abort' });
    await act(async () => { pending.resolve(listUsageLogs([log({ status: 'failed' })], { status: 'failed' })); });
    expect(screen.getByRole('listitem').textContent).toContain('stopped-model');
    expect(screen.getByRole('button', { name: /^成功/ }).textContent).toContain('7');
    expect(screen.getByRole('button', { name: /^失败/ }).textContent).toContain('2');
    expect(screen.getByRole('button', { name: /^客户端断开/ }).textContent).toContain('1');
    expect(server.requests(LIST)).toHaveLength(3);
    expect(server.requests('POST /api/trpc/usage.summary')).toHaveLength(0);
  });

  it('列表行副标题显示密钥名，操练场调用不显示密钥名', async () => {
    serve(
      page([
        log({ id: 1, modelRequested: 'model-app', downstreamApiKeyId: 1 }),
        log({ id: 2, modelRequested: 'model-playground', downstreamApiKeyId: null }),
      ]),
    );
    renderPage(<LogsPage />);
    const items = await screen.findAllByRole('listitem');
    expect(within(items[0]!).getByRole('button').textContent).toContain('命令行');
    expect(within(items[1]!).queryByText('命令行')).toBeNull();
  });

  it('打开详情时只给正在看的日志行加上选中标记，关闭后移除', async () => {
    const entry = log({ id: 2, modelRequested: 'model-selected' });
    serve(page([log(), entry]));
    server.on({ 'GET /api/trpc/usage.detail': { billingDetails: null, ...entry } });
    renderPage(<LogsPage />);
    const [first, second] = await screen.findAllByRole('listitem');
    const button = within(second!).getByRole('button');
    fireEvent.click(button);
    const drawer = await screen.findByRole('dialog', { name: 'model-selected' });
    expect(button.getAttribute('aria-current')).toBe('true');
    expect(second!.querySelector('[data-open-mark="row"]')).toBeTruthy();
    expect(first!.querySelector('[data-open-mark]')).toBeNull();
    fireEvent.click(within(drawer).getByRole('button', { name: '关闭model-selected' }));
    await vi.waitFor(() => expect(second!.querySelector('[data-open-mark]')).toBeNull());
  });

  it.each(['还有另一个前驱', '只有这一对', '读取失败', '超过 300 条'])('未筛选的分页只有一对候选，详情先核对完整窗口（%s）', async (result) => {
    const first = log({ status: 'failed', terminationReason: 'upstream_error', httpStatus: 503, errorMessage: '[session:one]' });
    const next = log({
      id: 2, channelId: 2, accountId: 2, retryCount: 1, errorMessage: '[session:one]', createdAt: '2026-01-02T03:04:06Z',
    });
    const other = { ...first, id: 3, channelId: 3, createdAt: '2026-01-02T03:03:58Z' };
    const pair = [next, first];
    const checked = deferred<InsightLogsResponse | Response>();
    serve((query) => {
      if (!query.has('from')) return page(pair, { totalCount: 51 });
      if (query.get('offset') === '100') return page([other], { totalCount: 101 });
      return checked.promise;
    });
    server.on({ 'GET /api/trpc/usage.detail': { billingDetails: null, ...first } });
    renderPage(<LogsPage />);
    const [, failure] = await screen.findAllByRole('listitem');
    fireEvent.click(within(failure!).getByRole('button'));
    const drawer = within(await screen.findByRole('dialog', { name: 'gpt-test' }));
    const independent = () => {
      expect(drawer.getByText('上游出错')).toBeTruthy();
      expect(drawer.getByText('通常过一会儿就会恢复')).toBeTruthy();
      expect(drawer.queryByText(/已换到|这次请求最后成功了/)).toBeNull();
      expect(drawer.queryByRole('button', { name: /备用.*成功/ })).toBeNull();
    };
    independent();
    const windows = () => server.requests(LIST).filter(({ query }) => query.has('from'));
    await vi.waitFor(() => expect(windows()).toHaveLength(1));
    const { query } = windows()[0]!;
    expect(Date.parse(query.get('from')!)).toBeLessThanOrEqual(Date.parse(other.createdAt));
    expect(Date.parse(query.get('to')!)).toBeGreaterThan(Date.parse(next.createdAt!));
    const fullPage = [...pair, ...Array.from({ length: 98 }, (_, index) => log({ id: index + 4 }))];
    await act(async () => {
      if (result === '读取失败') checked.resolve(reply(503));
      else if (result === '超过 300 条') checked.resolve(page(fullPage, { totalCount: 301 }));
      else if (result === '还有另一个前驱') checked.resolve(page(fullPage, { totalCount: 101 }));
      else checked.resolve(page(pair));
    });
    if (result === '只有这一对') {
      expect(await drawer.findByText('已换到 备用，这次请求最后成功了')).toBeTruthy();
      expect(drawer.getByRole('button', { name: /备用.*成功/ })).toBeTruthy();
      // 后台再次核对时缓存还在，进行中或失败都不能沿用之前的结论。
      const refresh = deferred<Response>();
      serve((query) => query.has('from') ? refresh.promise : page(pair));
      act(() => invalidateDomains(['usage']));
      independent();
      await act(async () => refresh.resolve(reply(503)));
      independent();
    } else {
      expect(windows().map(({ query }) => query.get('offset'))).toEqual(result === '还有另一个前驱' ? ['0', '100'] : ['0']);
      independent();
    }
  });

  it.each([
    log({ status: 'failed', terminationReason: 'upstream_error', httpStatus: 503 }),
    log({ errorMessage: '[session:one]' }),
  ])('没有会话的失败或单次成功不查询附近记录（$status）', async (entry) => {
    serve(page([entry]));
    server.on({ 'GET /api/trpc/usage.detail': { billingDetails: null, ...entry } });
    renderPage(<LogsPage />, { path: '/logs?detail=1' });
    await screen.findByRole('dialog', { name: 'gpt-test' });
    expect(server.requests(LIST).some(({ query }) => query.has('from'))).toBe(false);
  });

  it('站点筛选下不猜测接手关系，详情脱离筛选核对后有多个候选也不连', async () => {
    const first = log({ status: 'failed', terminationReason: 'upstream_error', httpStatus: 503, errorMessage: '[session:one]' });
    const other = { ...first, id: 3, channelId: 3, siteId: 2 };
    const next = log({ id: 2, channelId: 2, accountId: 2, retryCount: 1, errorMessage: '[session:one]' });
    serve((query) => page(query.has('siteId') ? [next, first] : [next, first, other]));
    server.on({ 'GET /api/trpc/usage.detail': { billingDetails: null, ...next } });
    renderPage(<LogsPage />, { path: '/logs?siteId=1' });
    const [success, failure] = await screen.findAllByRole('listitem');
    expect(failure!.textContent).not.toContain('已换');
    fireEvent.click(within(success!).getByRole('button'));
    const drawer = within(await screen.findByRole('dialog'));
    await vi.waitFor(() => expect(lastQuery()).toHaveProperty('from'));
    expect(lastQuery()).not.toHaveProperty('siteId');
    expect(lastQuery()).not.toHaveProperty('accountId');
    expect(drawer.getByText('之前还试过 1 次')).toBeTruthy();
    expect(drawer.queryByText('上游出错')).toBeNull();
  });

  it('单独筛选连接时，详情能从附近的完整记录找回另一条连接的尝试', async () => {
    const first = log({ status: 'failed', terminationReason: 'upstream_error', httpStatus: 503, errorMessage: '[session:one]' });
    const next = log({ id: 2, channelId: 2, accountId: 2, retryCount: 1, errorMessage: '[session:one]' });
    serve((query) => page(query.has('accountId') ? [next] : [next, first]));
    server.on({ 'GET /api/trpc/usage.detail': { billingDetails: null, ...next } });
    renderPage(<LogsPage />, { path: '/logs?accountId=2&detail=2' });
    const drawer = within(await screen.findByRole('dialog'));
    expect(await drawer.findByRole('button', { name: /主账号.*上游出错/ })).toBeTruthy();
    expect(drawer.queryByText('之前还试过 1 次')).toBeNull();
  });

  it.each([
    ['success', 'zh', '已换到 备用，这次请求最后成功了'],
    ['failed', 'zh', '已换到 备用，最后还是失败了'],
    ['retried', 'zh', '已换到 备用，后续结果未确认'],
    ['retried', 'en', 'Switched to 备用. The final result is unknown'],
  ])('换过通道时，详情按最后一次尝试的状态 %s 说明结果并保留连接名（%s）', async (status, language, expected) => {
    localStorage.setItem('app_language', language);
    const first = log({ status: 'failed', terminationReason: 'upstream_error', httpStatus: 503, errorMessage: '[session:one]' });
    const next = { ...first, id: 2, channelId: 2, accountId: 2, retryCount: 1, status: 'retried', createdAt: '2026-01-02T03:04:06.000Z' };
    const last = log({
      id: 3, channelId: 3, retryCount: 2, status, createdAt: '2026-01-02T03:04:07.000Z', errorMessage: '[session:one]',
      terminationReason: status === 'success' ? 'completed' : 'upstream_error',
      httpStatus: status === 'success' ? 200 : 503,
    });
    serve(page([last, next, first]));
    server.on({ 'GET /api/trpc/usage.detail': { billingDetails: null, ...first } });
    renderPage(<LogsPage />, { path: '/logs?detail=1' });
    const drawer = within(await screen.findByRole('dialog', { name: 'gpt-test' }));
    expect(await drawer.findByText(expected)).toBeTruthy();
  });

  it('没有计费明细的失败尝试仍能在详情看到记录的费用', async () => {
    const entry = log({ status: 'failed', terminationReason: 'upstream_error', httpStatus: 503, estimatedCost: 0.05 });
    serve(page([entry]));
    server.on({ 'GET /api/trpc/usage.detail': { billingDetails: null, ...entry } });
    renderPage(<LogsPage />, { path: '/logs?detail=1' });
    const drawer = within(await screen.findByRole('dialog', { name: 'gpt-test' }));
    expect(drawer.getByText('上游出错')).toBeTruthy();
    expect(drawer.getByText('费用')).toBeTruthy();
    expect(drawer.getByText('$0.05')).toBeTruthy();
  });

  it('只标记转换或多次发送，展开后显示实际协议和传输方式', async () => {
    const model = 'long-model-name-for-protocol-observations-2026-12-25';
    const entry = log({
      modelRequested: model,
      protocol: parseProxyLogMetadata('[wire:1|messages|websocket|completed|/v1/responses,sse,,credentials|/v1/responses,sse,oauth_refresh,credentials]').protocol,
    });
    serve(page([entry, log({ id: 2 }), log({
      id: 3, protocol: parseProxyLogMetadata('[wire:1|chat|http||/v1/chat/completions,http,]').protocol,
    })]));
    server.on({ 'GET /api/trpc/usage.detail': { billingDetails: null, ...entry } });
    renderPage(<LogsPage />, { path: '/logs', width: 375 });
    expect(await screen.findAllByText('已转换')).toHaveLength(1);
    expect(screen.getByTitle(model).textContent).toBe(model);
    expect(screen.getAllByText('发送 2 次')).toHaveLength(1);
    expect(screen.queryByText('未转换')).toBeNull();
    fireEvent.click(screen.getByText('已转换'));
    const drawer = within(await screen.findByRole('dialog', { name: model }));
    fireEvent.click(drawer.getByRole('button', { name: '协议' }));
    expect(drawer.getByText('Messages → Responses')).toBeTruthy();
    expect(drawer.getByText('WebSocket → SSE')).toBeTruthy();
    expect(drawer.getByText('刷新凭据')).toBeTruthy();
    expect(drawer.getAllByText('已处理（账户凭据）')).toHaveLength(2);
    expect(drawer.queryByText('已处理（兼容重发）')).toBeNull();
    expect(drawer.getByText('发送次数')).toBeTruthy();
  });

  it('只发送一次且没有转换时用客户端协议名作摘要', async () => {
    const entry = log({ protocol: parseProxyLogMetadata('[wire:1|chat|http||/v1/chat/completions,http,]').protocol });
    serve(page([entry]));
    server.on({ 'GET /api/trpc/usage.detail': { billingDetails: null, ...entry } });
    renderPage(<LogsPage />, { path: '/logs?detail=' + entry.id });
    const drawer = within(await screen.findByRole('dialog'));
    expect(await drawer.findByText('Chat Completions')).toBeTruthy();
    expect(drawer.queryByText('未转换')).toBeNull();
    fireEvent.click(drawer.getByRole('button', { name: '协议' }));
    expect(drawer.getByText('未转换')).toBeTruthy();
    expect(drawer.getByText('/v1/chat/completions')).toBeTruthy();
  });

  it('从链接打开一条失败记录：先说原因，再列调用信息和计费明细；关闭后地址复原', async () => {
    serve(page(many));
    server.on({
      'GET /api/trpc/usage.detail': log({
        id: 9,
        status: 'failed',
        httpStatus: 429,
        errorMessage: 'quota exceeded',
        billingDetails: {
          quotaType: 0,
          usage: { promptTokens: 100, completionTokens: 20, totalTokens: 120, cacheReadTokens: 60, cacheCreationTokens: 0, billablePromptTokens: 40, promptTokensIncludeCache: true },
          pricing: { modelRatio: 1, completionRatio: 4, cacheRatio: 0.1, cacheCreationRatio: 1.25, groupRatio: 0.8 },
          breakdown: { inputPerMillion: 2, outputPerMillion: 8, cacheReadPerMillion: 0.2, cacheCreationPerMillion: 2.5, inputCost: 0.00008, outputCost: 0.00016, cacheReadCost: 0.000012, cacheCreationCost: 0, totalCost: 0.000252 },
        },
      }),
    });
    const view = renderPage(<LogsPage />, { path: '/logs?detail=9' });
    const drawer = await screen.findByRole('dialog', { name: 'gpt-test' });
    expect(within(drawer).getByText('额度用完或限流')).toBeTruthy();
    expect(within(drawer).getByText('账户余额或额度不足，请检查站点余额')).toBeTruthy();
    expect((await within(drawer).findByText('命令行')).closest('a')?.getAttribute('href')).toBe('/downstream-keys?edit=1');
    expect(within(drawer).getByText('Codex')).toBeTruthy();
    expect(within(drawer).getByText('HTTP 429')).toBeTruthy();
    expect(within(within(drawer).getByText('缓存读取').parentElement!).getByText('60')).toBeTruthy();
    expect(within(drawer).queryByRole('button', { name: '协议' })).toBeNull();
    expect(await within(drawer).findByText('分组倍率')).toBeTruthy();
    expect(within(drawer).getByText('$0.000252')).toBeTruthy();
    fireEvent.click(within(drawer).getByRole('button', { name: '关闭gpt-test' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(view.address()).toBe('/logs');
  });

  it('成功的记录也能检查路由和在操练场重试', async () => {
    serve(page(many));
    server.on({ 'GET /api/trpc/usage.detail': log({ id: 2, modelRequested: 'a/b', billingDetails: null }) });
    renderPage(<LogsPage />, { path: '/logs?detail=2' });
    const drawer = await screen.findByRole('dialog', { name: 'a/b' });
    const trip = within(within(drawer).getByRole('list', { name: '这次请求经过的路' }));
    expect(trip.getByText('首字').parentElement?.textContent).toContain('300 ms');
    expect(trip.getByText('流式输出').parentElement?.textContent).toContain('900 ms');
    expect(within(drawer).getByText('检查路由').closest('a')?.getAttribute('href')).toBe('/routes?model=a%2Fb');
    expect(within(drawer).getByText('在操练场重试').closest('a')?.getAttribute('href')).toBe('/playground?model=a%2Fb&fromLog=2');
  });

  function serveExport(count: number) {
    server.on({
      'POST /api/trpc/usage.export': ({ body: { to, maxId, timezone } }: { body: InsightLogsResponse['snapshot'] }) =>
        new Response('id\n1', { headers: {
          'content-type': 'text/csv', 'x-export-count': String(count), 'x-export-limit': '10000', 'x-export-maximum-id': String(maxId),
          'x-export-from': '2026-12-01T00:00:00Z', 'x-export-to': to, 'x-export-timezone': timezone, 'x-export-currency': 'USD',
        } }),
    });
    vi.stubGlobal('URL', Object.assign(URL, { createObjectURL: () => 'blob:test', revokeObjectURL: () => {} }));
    return vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
  }

  it('导出使用当前的筛选条件', async () => {
    serve(page(many));
    serveExport(many.length);
    renderPage(<LogsPage />, { path: '/logs?keyId=1' });
    await screen.findAllByRole('listitem');
    fireEvent.click(screen.getByRole('button', { name: '导出当前结果' }));
    expect(await screen.findByText('已导出 6 条日志')).toBeTruthy();
    expect(server.requests('POST /api/trpc/usage.export')[0]!.body).toEqual({
      ...page(many).snapshot, status: 'all', search: '', downstreamApiKeyId: 1, timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    });
  });

  it('取消未返回的导出请求后立即恢复导出按钮，不重复请求或报错', async () => {
    serve(page(many));
    const pending = deferred<Response>();
    server.on({ 'POST /api/trpc/usage.export': () => pending.promise });
    const error = vi.spyOn(toast, 'error');
    renderPage(<LogsPage />);
    await screen.findAllByRole('listitem');
    fireEvent.click(screen.getByRole('button', { name: '导出当前结果' }));
    await waitFor(() => expect(server.requests('POST /api/trpc/usage.export')).toHaveLength(1));
    fireEvent.click(screen.getByRole('button', { name: '取消导出' }));
    await screen.findByRole('button', { name: '导出当前结果' });
    await act(async () => pending.resolve(reply(503)));
    expect(server.requests('POST /api/trpc/usage.export')).toHaveLength(1);
    expect(error).not.toHaveBeenCalled();
  });

  it.each(['正在加载', '加载失败'])('第二页%s时仍能取消导出，迟到的有效文件不会下载或触发提示', async (state) => {
    const first = page([log({ id: 51 })], { totalCount: 51, successCount: 51 });
    const next = deferred<Response>();
    serve(query => query.get('offset') === '50' ? next.promise : first);
    const save = serveExport(first.total);
    const error = vi.spyOn(toast, 'error');
    // 传输层已校验完 CSV，只延迟把结果交给页面，确保取消后仍会收到有效文件。
    const ready = deferred<void>();
    const deliver = deferred<void>();
    const exportLogs = api.exportInsightLogs;
    const request = vi.spyOn(api, 'exportInsightLogs').mockImplementationOnce(async (...args) => {
      const file = await exportLogs(...args);
      ready.resolve();
      await deliver.promise;
      return file;
    });
    renderPage(<LogsPage />);
    fireEvent.click(await screen.findByRole('button', { name: '导出当前结果' }));
    await ready.promise;
    fireEvent.click(paging().getByRole('button', { name: '下一页' }));
    await waitFor(() => expect(lastQuery()).toMatchObject({ offset: '50', maxId: '51', to: first.snapshot.to }));
    if (state === '加载失败') {
      await act(async () => next.resolve(reply(503)));
      await screen.findByRole('alert');
    }
    const signal = request.mock.calls[0]![1]?.signal;
    expect(signal?.aborted).toBe(false);
    fireEvent.click(screen.getByRole('button', { name: '取消导出' }));
    expect(signal?.aborted).toBe(true);
    await act(async () => deliver.resolve());
    expect(screen.queryByRole('button', { name: /导出/ })).toBeNull();
    expect(server.requests('POST /api/trpc/usage.export')).toHaveLength(1);
    expect(save).not.toHaveBeenCalled();
    expect(screen.queryByText(/已导出/)).toBeNull();
    expect(error).not.toHaveBeenCalled();
  });

  it('正在记录调试时可以打开记录并停止', async () => {
    serve(page(many));
    server.on({
      'GET /api/trpc/settings.read': { ...settings, proxyDebugTraceEnabled: true },
      'GET /api/trpc/usage.traces': {
        items: [{ id: 4, createdAt: '2026-01-02T03:04:05.000Z', downstreamPath: '/v1/responses', clientKind: 'codex', requestedModel: 'gpt-debug', finalStatus: 'failed' }],
        total: 1,
      },
      'POST /api/trpc/settings.save': {
        success: true, message: '设置已保存', persistedFields: ['proxyDebugTraceEnabled'],
        application: { state: 'applied', appliedFields: ['proxyDebugTraceEnabled'], pendingFields: [], restartRequired: false },
      },
    });
    renderPage(<LogsPage />);
    fireEvent.click(await screen.findByRole('button', { name: '调试记录' }));
    const drawer = await screen.findByRole('dialog', { name: '调试记录' });
    expect(await within(drawer).findByText('gpt-debug')).toBeTruthy();
    fireEvent.click(within(drawer).getByRole('button', { name: '停止记录' }));
    expect(await screen.findByText('已停止记录')).toBeTruthy();
    expect(server.requests('POST /api/trpc/settings.save')[0]!.body).toEqual({ proxyDebugTraceEnabled: false });
  });
});

describe('最近调用的结果', () => {
  it('在编辑器外点最近调用直接前往该连接的日志', async () => {
    serve(page(many));
    const view = renderPage(<Streak of={{ accountId: 1 }} />);
    fireEvent.click(await screen.findByRole('link', { name: '最近 6 次都成功了' }));
    await waitFor(() => expect(view.address()).toBe('/logs?accountId=1'));
    expect(screen.queryByRole('alertdialog')).toBeNull();
  });

  const success = log();
  const stopped = log({ status: 'failed', terminationReason: 'client_abort' });
  const failed = log({ status: 'failed', terminationReason: 'upstream_error' });
  const retried = log({ status: 'retried', terminationReason: 'upstream_error' });
  it.each([
    ['最近 4 次都成功了', [success, success, success, success]],
    ['最近 4 次没有失败', [stopped, stopped, stopped, stopped]],
    ['最近 4 次没有失败', [success, stopped, success, stopped]],
    ['最近 4 次全部失败', [failed, failed, failed, failed]],
    ['最近 4 次失败了 2 次', [failed, stopped, retried, success]],
  ] as const)('%s', async (text, calls) => {
    serve(page(calls.map((call, index) => ({ ...call, id: index + 1 }))));
    renderPage(<Streak of={{ accountId: 1 }} />);
    expect(await screen.findByRole('link', { name: text })).toBeTruthy();
  });
});
