// @vitest-environment jsdom
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { renderPage, reply, server, setupPageTests } from '@/testing/page';
import { account, downstreamKey, site } from '@/testing/records';
import { invalidateDomains } from '@/app/domainResources';
import type { DashboardInsightResponse, DashboardInsightSample } from '../../../../shared/routingInsights';
// 图表按需加载，提前引入，测试里展开时不用等模块首次编译。
import './dashboard/DashboardCharts';
import DashboardPage from './DashboardPage';

setupPageTests();

const ago = (minutes: number) => new Date(Date.now() - minutes * 60_000).toISOString();

function sample(value: Partial<DashboardInsightSample> = {}): DashboardInsightSample {
  return {
    id: 1,
    createdAt: ago(30),
    modelActual: 'chat-model',
    modelRequested: 'chat-model',
    status: 'success',
    latencyMs: 400,
    promptTokens: 10,
    completionTokens: 20,
    totalTokens: 30,
    estimatedCost: 0.5,
    accessType: 'account',
    terminationReason: 'completed',
    siteId: 1,
    siteName: '站点 1',
    platform: 'new-api',
    accountId: 1,
    vendor: 'OpenAI',
    ...value,
  };
}

function insights(
  samples: DashboardInsightSample[] = [sample()],
  value: Partial<DashboardInsightResponse> = {},
): DashboardInsightResponse {
  const now = new Date().toISOString();
  return {
    generatedAt: now,
    timezone: 'UTC',
    scope: 'all',
    window: { from: ago(2880), to: now },
    coverage: {
      from: ago(10_000),
      to: now,
      complete: true,
      unknownAccessCount: 0,
      missingUsageCount: 0,
      reason: [],
      rowBudget: 20_000,
    },
    samples,
    calendar: { projectedThrough: null, complete: true, days: [] },
    scopeCounts: { all: samples.length, account: samples.length, oauth: 0, unknown: 0 },
    ...value,
  };
}

const summary = (hasCalls = true) =>
  ({ totalModels: 3, siteModelCounts: {}, totalRoutes: 4, readyRoutes: 3, hasCalls });

function serve(routes: Record<string, unknown> = {}) {
  server.on({
    'GET /api/stats/routing-insights': () => insights(),
    'GET /api/accounts': { accounts: [account({ balance: 12 })] },
    'GET /api/sites': [site()],
    'GET /api/stats/dashboard-resources': summary(),
    'GET /api/downstream-keys': { success: true, items: [downstreamKey()] },
    'GET /api/stats/dashboard': { siteAvailability: [], modelAnalysis: { callRanking: [] } },
    'GET /api/stats/site-trend': { trend: [] },
    ...routes,
  });
}

const card = async (name: string) => within(await screen.findByRole('region', { name }));
const pi = () => screen.getByRole('button', { name: '和 π 打个招呼' });
const mood = () => pi().querySelector('[data-pi-state]')?.getAttribute('data-pi-state');

describe('快速开始', () => {
  const fresh = {
    'GET /api/stats/routing-insights': () => insights([]),
    'GET /api/stats/dashboard-resources': summary(false),
  };

  it('还没有连接时给出三种接入方式', async () => {
    serve({
      ...fresh,
      'GET /api/accounts': { accounts: [] },
      'GET /api/sites': [],
      'GET /api/downstream-keys': { success: true, items: [] },
    });
    renderPage(<DashboardPage />);
    const guide = await card('快速开始');
    expect(guide.getByRole('link', { name: /中转站或第三方/ }).getAttribute('href')).toBe('/sites?create=1&from=dashboard');
    expect(guide.getByRole('link', { name: /官方 API Key/ }).getAttribute('href')).toBe('/sites?connect=any&from=dashboard');
    expect(guide.getByRole('link', { name: /订阅账号/ }).getAttribute('href')).toBe('/oauth?create=1');
    // 没有调用过时不摆一排空图表。
    expect(screen.queryByRole('region', { name: '核心指标' })).toBeNull();
    expect(screen.queryByRole('button', { name: '更多图表' })).toBeNull();
  });

  it.each([
    ['有连接、没有密钥', [], '创建密钥', '/downstream-keys?create=1'],
    ['有密钥、没有调用过', [downstreamKey()], '打开操练场', '/playground'],
  ])('%s时，只给出下一步的按钮', async (_name, items, label, to) => {
    serve({
      ...fresh,
      'GET /api/downstream-keys': { success: true, items },
    });
    renderPage(<DashboardPage />);
    const guide = await card('快速开始');
    expect(guide.getByText(label).closest('a')?.getAttribute('href')).toBe(to);
    const current = guide.getAllByRole('listitem').filter((step) => step.getAttribute('aria-current') === 'step');
    expect(current).toHaveLength(1);
  });

  it('连接读不到模型时说明原因', async () => {
    serve({
      ...fresh,
      'GET /api/accounts': { accounts: [account({ modelCount: 0 })] },
    });
    renderPage(<DashboardPage />);
    expect((await card('快速开始')).getByText('连接已启用，但没有读到模型。')).toBeTruthy();
  });

  it('用过之后连接全部停用，提示去查看连接', async () => {
    serve({ 'GET /api/accounts': { accounts: [account({ status: 'disabled' })] } });
    renderPage(<DashboardPage />);
    const warning = await card('没有可用的连接');
    expect(warning.getByText('查看连接').closest('a')?.getAttribute('href')).toBe('/sites');
  });

  it('连接可用并且调用过，就不再显示', async () => {
    serve();
    renderPage(<DashboardPage />);
    await card('核心指标');
    await waitFor(() => expect(server.requests('GET /api/downstream-keys')).toHaveLength(1));
    expect(screen.queryByRole('region', { name: '快速开始' })).toBeNull();
  });

  it('概况还是旧结果，但密钥已有用量时，也算调用过', async () => {
    serve({
      ...fresh,
      'GET /api/accounts': { accounts: [account({ status: 'disabled' })] },
      'GET /api/downstream-keys': { success: true, items: [downstreamKey({ usedRequests: 1 })] },
    });
    renderPage(<DashboardPage />);
    await card('没有可用的连接');
    expect(screen.queryByRole('region', { name: '快速开始' })).toBeNull();
  });
});

describe('概况', () => {
  it('以前用过、最近没有调用时，图表照常显示', async () => {
    serve({ 'GET /api/stats/routing-insights': () => insights([]) });
    renderPage(<DashboardPage />);
    await card('核心指标');
    expect((await card('24h 趋势')).getByText('近 24 小时没有调用')).toBeTruthy();
    expect(screen.getByRole('button', { name: '更多图表' })).toBeTruthy();
    expect(screen.queryByRole('region', { name: '快速开始' })).toBeNull();
  });

  it('概况比调用统计先读完时，第一次调用后照常显示图表', async () => {
    serve({ 'GET /api/stats/dashboard-resources': summary(false) });
    renderPage(<DashboardPage />);
    await card('核心指标');
    expect(screen.queryByRole('region', { name: '快速开始' })).toBeNull();
  });

  it('有调用但没有费用记录时，趋势不会说成没有调用', async () => {
    serve({ 'GET /api/stats/routing-insights': () => insights([sample({ estimatedCost: null })]) });
    renderPage(<DashboardPage />);
    const trend = await card('24h 趋势');
    expect(trend.getByText('近 24 小时的调用没有费用记录')).toBeTruthy();
    fireEvent.click(trend.getByRole('button', { name: '调用' }));
    expect(trend.queryByText(/^近 24 小时(没有调用|的调用没有费用记录)$/)).toBeNull();
  });

  it('近期没有调用时，健康评分不说路由畅通', async () => {
    serve({ 'GET /api/stats/routing-insights': () => insights([]) });
    renderPage(<DashboardPage />);
    const health = await card('健康评分');
    expect(mood()).toBe('unknown');
    fireEvent.click(pi());
    expect(health.getByText('3 条路由可用')).toBeTruthy();
    expect(health.queryByText(/畅通/)).toBeNull();
  });

  it('刷新失败时，不用上一次的评分说路由畅通，恢复后再说', async () => {
    serve();
    renderPage(<DashboardPage />);
    const health = await card('健康评分');
    expect(mood()).toBe('success');
    expect(health.getByText('运行平稳')).toBeTruthy();

    server.on({ 'GET /api/stats/dashboard-resources': reply(500, { message: '概况暂时不可用' }) });
    act(() => invalidateDomains(['usage']));
    expect((await screen.findByRole('alert')).textContent).toContain('概况暂时不可用');
    expect(mood()).toBe('unknown');
    expect(health.queryByText('运行平稳')).toBeNull();
    expect(health.getByText('上次的评分，还没有更新')).toBeTruthy();
    fireEvent.click(pi());
    expect(health.getByText('3 条路由可用')).toBeTruthy();

    // 重试还没有结果时，仍然不知道现在是否正常。
    let finish = () => {};
    server.on({
      'GET /api/stats/dashboard-resources': () =>
        new Promise((resolve) => { finish = () => resolve(summary()); }),
    });
    const before = server.requests('GET /api/stats/dashboard-resources').length;
    act(() => invalidateDomains(['usage']));
    await waitFor(() => expect(server.requests('GET /api/stats/dashboard-resources')).toHaveLength(before + 1));
    expect(health.queryByText(/畅通/)).toBeNull();
    expect(health.getByText('上次的评分，还没有更新')).toBeTruthy();
    fireEvent.click(pi());
    expect(health.getByText('3 条路由可用')).toBeTruthy();

    finish();
    // 气泡只停留片刻，等新数据时重复点开。
    await waitFor(() => {
      fireEvent.click(pi());
      expect(health.getByText('3 条路由畅通！')).toBeTruthy();
    });
    expect(screen.queryByRole('alert')).toBeNull();
    expect(health.getByText('运行平稳')).toBeTruthy();
  });

  it('隔了一分钟以上再回到页面，读到新数据前不把旧评分当成现在的状态', async () => {
    serve();
    renderPage(<DashboardPage />);
    const health = await card('健康评分');
    expect(mood()).toBe('success');

    let finish = () => {};
    server.on({
      'GET /api/stats/dashboard-resources': () =>
        new Promise((resolve) => { finish = () => resolve(summary()); }),
    });
    const refresh = async (event: () => void) => {
      const before = server.requests('GET /api/stats/dashboard-resources').length;
      act(event);
      await waitFor(() => expect(server.requests('GET /api/stats/dashboard-resources')).toHaveLength(before + 1));
    };

    // 数据还新时，正常刷新不改变状态。
    await refresh(() => invalidateDomains(['usage']));
    expect(mood()).toBe('success');
    await act(async () => finish());

    const now = Date.now();
    const clock = vi.spyOn(Date, 'now').mockReturnValue(now + 71_000);
    try {
      await refresh(() => { document.dispatchEvent(new Event('visibilitychange')); });
      expect(await health.findByText('上次的评分，还没有更新')).toBeTruthy();
      expect(mood()).toBe('unknown');

      finish();
      expect(await health.findByText('运行平稳')).toBeTruthy();
      expect(mood()).toBe('success');
    } finally {
      clock.mockRestore();
    }
  });

  it('刷新一直没有结果，超过时限后不再把旧评分当成现在的状态', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      serve();
      renderPage(<DashboardPage />);
      const health = await card('健康评分');
      server.on({ 'GET /api/stats/dashboard-resources': () => new Promise(() => {}) });

      // 每分钟的刷新刚发出时，数据还不算过期。
      await act(() => vi.advanceTimersByTimeAsync(62_000));
      expect(server.requests('GET /api/stats/dashboard-resources')).toHaveLength(2);
      expect(mood()).toBe('success');

      await act(() => vi.advanceTimersByTimeAsync(10_000));
      expect(health.getByText('上次的评分，还没有更新')).toBeTruthy();
      expect(mood()).toBe('unknown');
      expect(screen.queryByRole('alert')).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });

  it('只看一个渠道时调用记录被清空，仍然可以切回全部', async () => {
    serve({
      'GET /api/accounts': { accounts: [account(), account({ id: 2, oauthProvider: 'codex' })] },
    });
    renderPage(<DashboardPage />);
    const tabs = async () => within(await screen.findByRole('tablist', { name: '接入渠道筛选' }));
    fireEvent.click((await tabs()).getByRole('tab', { name: 'OAuth 接入' }));
    await waitFor(() => expect(server.requests('GET /api/stats/dashboard-resources')).toHaveLength(2));
    await card('健康评分');

    serve({
      'GET /api/stats/routing-insights': () => insights([]),
      'GET /api/stats/dashboard-resources': summary(false),
      'GET /api/downstream-keys': { success: true, items: [] },
    });
    act(() => invalidateDomains(['usage']));
    await waitFor(() => expect(screen.queryByRole('region', { name: '健康评分' })).toBeNull());
    fireEvent.click((await tabs()).getByRole('tab', { name: '全部渠道' }));
    await waitFor(() => expect(screen.queryByRole('tablist', { name: '接入渠道筛选' })).toBeNull());
  });

  it('只读到一部分时段时，趋势不会说成没有调用', async () => {
    const base = insights([]);
    serve({
      'GET /api/stats/routing-insights': {
        ...base,
        coverage: { ...base.coverage, from: ago(120), complete: false },
      },
    });
    renderPage(<DashboardPage />);
    expect((await card('24h 趋势')).getByText('统计不完整，无法确认近 24 小时有没有调用')).toBeTruthy();
  });

  it('读不到余额时，第一格显示可用的连接', async () => {
    serve({ 'GET /api/accounts': { accounts: [account(), account({ id: 2, status: 'disabled' })] } });
    renderPage(<DashboardPage />);
    const tiles = await card('核心指标');
    expect(tiles.getByRole('link', { name: '可用连接' })).toBeTruthy();
    expect(tiles.queryByRole('link', { name: '总余额' })).toBeNull();
    expect(await tiles.findByText('1/2')).toBeTruthy();
  });

  it('健康评分写出结论和可用的路由', async () => {
    serve();
    renderPage(<DashboardPage />);
    const health = await card('健康评分');
    expect(health.getByText('运行平稳')).toBeTruthy();
    expect(health.getByRole('link', { name: '3/4 条路由可用' }).getAttribute('href')).toBe('/routes');
  });

  it('趋势旁边写出最近一分钟的速率', async () => {
    serve({ 'GET /api/stats/routing-insights': () => insights([sample({ createdAt: ago(0.5), totalTokens: 1500 })]) });
    renderPage(<DashboardPage />);
    const trend = await card('24h 趋势');
    expect(trend.getByText('RPM 1')).toBeTruthy();
    expect(trend.getByText('TPM 1.5K')).toBeTruthy();
  });

  it('近期失败点开是那一条日志', async () => {
    serve({
      'GET /api/stats/routing-insights': () =>
        insights([sample(), sample({ id: 9, status: 'failed', terminationReason: 'timeout', modelActual: 'slow-model' })]),
    });
    renderPage(<DashboardPage />);
    const failures = await card('近期失败 1');
    expect(failures.getByText('slow-model').closest('a')?.getAttribute('href')).toBe('/logs?detail=9');
  });

  it('统计不完整时标出来', async () => {
    const base = insights();
    serve({
      'GET /api/stats/routing-insights': {
        ...base,
        coverage: { ...base.coverage, complete: false, missingUsageCount: 2, reason: [] },
      },
    });
    renderPage(<DashboardPage />);
    expect(await screen.findByText('统计不完整')).toBeTruthy();
  });

  it('切换渠道后按这个渠道重新请求', async () => {
    serve({
      'GET /api/accounts': { accounts: [account(), account({ id: 2, oauthProvider: 'codex' })] },
    });
    renderPage(<DashboardPage />);
    const tabs = within(await screen.findByRole('tablist', { name: '接入渠道筛选' })).getAllByRole('tab');
    fireEvent.click(tabs[2]!);
    await waitFor(() =>
      expect(
        server.requests('GET /api/stats/routing-insights').map((request) => request.query.get('scope')),
      ).toEqual(['all', 'oauth']),
    );
    expect(server.requests('GET /api/stats/dashboard-resources').at(-1)!.query.get('scope')).toBe('oauth');
    await card('核心指标');
  });

  it('停用一个连接', async () => {
    serve({
      'GET /api/accounts': { accounts: [account({ displayName: '主力' })] },
      'POST /api/accounts/batch': { success: true, successIds: [1], failedItems: [] },
    });
    renderPage(<DashboardPage />);
    const list = await card('站点与连接');
    fireEvent.click(list.getByRole('button', { name: '连接' }));
    fireEvent.click(list.getByRole('switch', { name: '启用连接 主力' }));
    expect(await screen.findByText('连接已停用')).toBeTruthy();
    expect(server.requests('POST /api/accounts/batch')[0]!.body).toMatchObject({ ids: [1], action: 'disable' });
  });

  it('读取失败时说明原因，可以重试', async () => {
    serve({ 'GET /api/stats/routing-insights': reply(500, { message: '统计暂时不可用' }) });
    renderPage(<DashboardPage />);
    expect((await screen.findByRole('alert')).textContent).toContain('统计暂时不可用');
    serve();
    fireEvent.click(screen.getByRole('button', { name: '重试' }));
    await card('核心指标');
  });
});

describe('更多图表', () => {
  // 首次展开要一次画完全部图表，慢机器上会超过 findBy 的时限，所以等模块加载并渲染完再继续。
  const open = async () => {
    const button = await screen.findByRole('button', { name: '更多图表' });
    await act(async () => {
      fireEvent.click(button);
      await import('./dashboard/DashboardCharts');
    });
  };
  const hours = (percent: number | null) =>
    Array.from({ length: 24 }, (_, index) => ({
      startUtc: ago((24 - index) * 60),
      totalRequests: percent === null ? 0 : 10,
      successCount: percent === null ? 0 : percent / 10,
      availabilityPercent: percent,
    }));
  const availability = (id: number, percent: number | null) => ({
    siteId: id,
    siteName: `站点 ${id}`,
    totalRequests: percent === null ? 0 : 240 - id,
    availabilityPercent: percent,
    averageLatencyMs: percent === null ? null : 800,
    buckets: hours(percent),
  });

  it('默认收起，也不请求这些数据；展开后下次打开还是展开的', async () => {
    serve();
    const first = renderPage(<DashboardPage />);
    await card('核心指标');
    expect(server.requests('GET /api/stats/dashboard')).toEqual([]);
    expect(screen.queryByRole('region', { name: '流量去向' })).toBeNull();
    await open();
    await card('流量去向');
    first.unmount();
    renderPage(<DashboardPage />);
    await card('流量去向');
    fireEvent.click(screen.getByRole('button', { name: '收起图表' }));
    expect(screen.queryByRole('region', { name: '流量去向' })).toBeNull();
  });

  it('站点可用性只列用过的站点，点开是这个站点', async () => {
    serve({
      'GET /api/stats/dashboard': {
        siteAvailability: [availability(1, 90), availability(2, null)],
        modelAnalysis: { callRanking: [] },
      },
    });
    renderPage(<DashboardPage />);
    await open();
    const sites = await card('24h 站点可用性');
    const row = await sites.findByRole('link', { name: /站点 1/ });
    expect(row.textContent).toContain('90%');
    expect(row.textContent).toContain('800 ms');
    expect(decodeURIComponent(row.getAttribute('href')!)).toBe('/sites?q=站点 1');
    expect(sites.queryByText('站点 2')).toBeNull();
    expect(server.requests('GET /api/stats/dashboard')[0]!.query.get('view')).toBe('insights');
  });

  it('站点多时先列一部分，可以全部展开', async () => {
    serve({
      'GET /api/stats/dashboard': {
        siteAvailability: Array.from({ length: 9 }, (_, index) => availability(index + 1, 100)),
        modelAnalysis: { callRanking: [] },
      },
    });
    renderPage(<DashboardPage />);
    await open();
    const sites = await card('24h 站点可用性');
    fireEvent.click(await sites.findByRole('button', { name: '全部 9' }));
    expect(sites.getAllByRole('listitem')).toHaveLength(9);
    fireEvent.click(sites.getByRole('button', { name: '收起' }));
    expect(sites.getAllByRole('listitem').length).toBeLessThan(9);
  });

  it('站点趋势可以换成更长的时间', async () => {
    serve({
      'GET /api/stats/site-trend': { trend: [{ date: '2026-12-01', sites: { '站点 1': { spend: 3, calls: 9 } } }] },
    });
    renderPage(<DashboardPage />);
    await open();
    const trend = await card('站点趋势');
    expect(await trend.findByText('合计 $3.00')).toBeTruthy();
    fireEvent.click(trend.getByRole('button', { name: '30 天' }));
    await waitFor(() =>
      expect(server.requests('GET /api/stats/site-trend').map((request) => request.query.get('days'))).toEqual([
        '7',
        '30',
      ]),
    );
    await trend.findByText('合计 $3.00');
    fireEvent.click(trend.getByRole('button', { name: '调用' }));
    expect(trend.getByText('合计 9')).toBeTruthy();
  });

  it('一项读取失败不影响其他图表，可以单独重试', async () => {
    serve({ 'GET /api/stats/site-trend': reply(500, { message: '趋势暂时不可用' }) });
    renderPage(<DashboardPage />);
    await open();
    const trend = await card('站点趋势');
    expect((await trend.findByRole('alert')).textContent).toBe('趋势暂时不可用');
    await card('流量去向');
    serve();
    fireEvent.click(trend.getByRole('button', { name: '重试' }));
    await waitFor(() => expect(trend.queryByRole('alert')).toBeNull());
  });

  it('只看一个渠道时，不显示分不出渠道的图表', async () => {
    serve({ 'GET /api/accounts': { accounts: [account(), account({ id: 2, oauthProvider: 'codex' })] } });
    renderPage(<DashboardPage />);
    await open();
    await card('24h 站点可用性');
    fireEvent.click(within(screen.getByRole('tablist', { name: '接入渠道筛选' })).getAllByRole('tab')[1]!);
    await waitFor(() => expect(screen.queryByRole('region', { name: '24h 站点可用性' })).toBeNull());
    await card('流量去向');
    expect(screen.queryByRole('region', { name: '站点趋势' })).toBeNull();
    expect(within(screen.getByRole('group', { name: '排行对象' })).queryByRole('button', { name: '7 天' })).toBeNull();
  });
});
