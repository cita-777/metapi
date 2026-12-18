import { getResponse } from 'msw';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api } from '../../../api';
import { getAuthToken, persistAuthSession } from '../../../authSession';
import { createDemoDataset, DEMO_LOG_COUNT } from './dataset';
import { createDemoHandlers, DEMO_MISSING_MESSAGE, DEMO_READ_ONLY_MESSAGE, DEMO_TOKEN } from './handlers';
import { settings } from './fixtures/settings';

const ORIGIN = 'http://demo.test';
const NOW = Date.parse('2026-12-15T08:00:00.000Z');
const dataset = createDemoDataset(NOW, 'Asia/Shanghai');
const handlers = createDemoHandlers(dataset, ORIGIN);

function memoryStorage() {
  const store = new Map<string, string>();
  return {
    getItem: (key: string) => store.get(key) ?? null,
    setItem: (key: string, value: string) => void store.set(key, value),
    removeItem: (key: string) => void store.delete(key),
  };
}

// 页面里的 api.* 原样调用，fetch 只换成 MSW 的处理器；没有处理器接管的请求直接让用例失败。
beforeEach(() => {
  vi.stubGlobal('localStorage', memoryStorage());
  persistAuthSession(globalThis.localStorage as Storage, DEMO_TOKEN);
  vi.stubGlobal('fetch', async (input: RequestInfo | URL, init?: RequestInit) => {
    const request = new Request(new URL(String(input), ORIGIN), init);
    const response = await getResponse(handlers, request);
    if (!response) throw new Error(`演示处理器未接管：${request.method} ${request.url}`);
    return response;
  });
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('demo handlers', () => {
  it('serves the dashboard, resource lists and settings through the real api client', async () => {
    await expect(api.getAuthInfo()).resolves.toEqual({ masked: 'demo****' });
    await expect(api.getWorkspaceInfo()).resolves.toEqual({ workspaceName: settings.workspaceName });
    await expect(api.getOperationsSettings()).resolves.toMatchObject({ workspaceName: settings.workspaceName });

    const sites = await api.getManagementSites();
    const { accounts } = await api.getManagementAccounts();
    expect(sites).toHaveLength(9);
    expect(accounts).toHaveLength(9);
    expect(new Set(accounts.map(account => account.siteId))).toEqual(new Set(sites.map(site => site.id)));
    await expect(api.getManagementAccountModels(accounts[0].id)).resolves.toMatchObject({ siteId: accounts[0].siteId, totalCount: 3 });
    await expect(api.getManagementAccountModels(999)).rejects.toMatchObject({ status: 404 });

    const insights = await api.getRoutingInsights('all');
    expect(insights.samples).toEqual([]);
    expect(insights.scopeCounts.all).toBeGreaterThan(0);
    expect(insights.calendar.days).toHaveLength(364);
    expect(insights.calendar.days.at(-1)?.calls).toBeGreaterThan(0);
    expect(insights.aggregates?.latency.spectrum).toHaveLength(48);
    const oauth = await api.getRoutingInsights('oauth');
    expect(oauth.scope).toBe('oauth');
    expect(oauth.scopeCounts).toEqual(insights.scopeCounts);
    await expect(api.getResourceCounts()).resolves.toEqual({ sites: 9, models: 9, routes: 9 });
    await expect(api.getDashboardResourceSummary('all')).resolves.toMatchObject({ totalModels: 9, totalRoutes: 9, readyRoutes: 9 });

    const marketplace = await api.getModelsMarketplace({ includePricing: true, scope: 'known' });
    expect(marketplace.models).toHaveLength(9);
    expect(marketplace.meta).toMatchObject({ includePricing: true, scope: 'known' });
  });

  it('pages through 10,000 generated usage logs with filters and details', async () => {
    const first = await api.getInsightLogs({ limit: 50, offset: 0 });
    expect(first.total).toBe(DEMO_LOG_COUNT);
    expect(first.items).toHaveLength(50);
    expect(first.items[0].id).toBe(DEMO_LOG_COUNT);

    const last = await api.getInsightLogs({ limit: 50, offset: DEMO_LOG_COUNT - 50 });
    expect(last.items).toHaveLength(50);
    expect(last.items.at(-1)?.id).toBe(1);
    const times = [...first.items, ...last.items].map(row => Date.parse(row.createdAt ?? ''));
    expect(times).toEqual([...times].sort((a, b) => b - a));
    await expect(api.getInsightLogs({ limit: 50, offset: DEMO_LOG_COUNT })).resolves.toMatchObject({ items: [], total: DEMO_LOG_COUNT });

    const failed = await api.getInsightLogs({ status: 'failed', limit: 100, offset: 0 });
    expect(failed.total).toBe(dataset.logs().filter(row => row.status === 'failed').length);
    expect(failed.total).toBeGreaterThan(0);
    expect(failed.items.every(row => row.status === 'failed')).toBe(true);
    expect(failed.summary.failedCount).toBe(failed.total);

    const detail = await api.getInsightLogDetail(first.items[3].id);
    expect(detail).toEqual(first.items[3]);
    await expect(api.getInsightLogDetail(DEMO_LOG_COUNT + 1)).rejects.toMatchObject({ status: 404 });
  });

  it('matches route models and previews decisions with the server pattern rules', async () => {
    const routes = await api.getManagementRoutes();
    expect(routes).toHaveLength(9);
    await expect(api.getRoutesSummary()).resolves.toHaveLength(9);
    await expect(api.getRouteChannels(routes[0].id)).resolves.toEqual(routes[0].channels);
    await expect(api.getRouteChannels(999)).rejects.toMatchObject({ status: 404 });

    await expect(api.matchRouteModels('nebula-chat-*')).resolves.toMatchObject({ matches: expect.arrayContaining(['nebula-chat-1', 'nebula-chat-6']) });
    await expect(api.matchRouteModels('re:^nebula-chat-[12]$')).resolves.toEqual({ matches: ['nebula-chat-1', 'nebula-chat-2'] });
    await expect(api.matchRouteModels('re:(')).resolves.toEqual({ matches: [], error: '无效或不支持的正则表达式' });

    const { decisions } = await api.getRouteWideDecisionsBatch([1, 2, 999]);
    expect(Object.keys(decisions).sort()).toEqual(['1', '2']);
    const top = decisions['1'].candidates.filter(candidate => candidate.probability > 0);
    expect(top.reduce((sum, candidate) => sum + candidate.probability, 0)).toBeCloseTo(100, 0);
  });

  it('rejects writes and unknown endpoints without dropping the demo session', async () => {
    await expect(api.updateManagementSite(1, { name: 'x' })).rejects.toMatchObject({ status: 405, message: DEMO_READ_ONLY_MESSAGE });
    await expect(api.getRoutesLite()).rejects.toMatchObject({ status: 501, message: DEMO_MISSING_MESSAGE });
    await expect(api.exportInsightLogs({})).rejects.toMatchObject({ status: 501 });
    expect(getAuthToken()).toBe(DEMO_TOKEN);
  });

  it('answers auth info only for a bearer token and keeps other origins off the network', async () => {
    const anonymous = await getResponse(handlers, new Request(`${ORIGIN}/api/settings/auth/info`));
    expect(anonymous?.status).toBe(401);

    const invalid = await getResponse(handlers, new Request(`${ORIGIN}/api/settings/auth/info`, {
      headers: { authorization: 'Basic example' },
    }));
    expect(invalid?.status).toBe(401);

    const external = await getResponse(handlers, new Request('https://icons.example.invalid/openai.png'));
    expect(external?.status).toBe(404);
    expect(await external?.text()).toBe('');

    // 同源页面资源不属于接口路径，交还给浏览器正常加载。
    await expect(getResponse(handlers, new Request(`${ORIGIN}/assets/index.js`))).resolves.toBeUndefined();
    await expect(getResponse(handlers, new Request(`${ORIGIN}/apidocs`))).resolves.toBeUndefined();
  });

  it('derives the same data for the same clock', () => {
    const again = createDemoDataset(NOW, 'Asia/Shanghai');
    expect(again.logs().slice(0, 20)).toEqual(dataset.logs().slice(0, 20));
    expect(again.insights('all')).toEqual(dataset.insights('all'));
    expect(again.decisions).toEqual(dataset.decisions);
  });

  it('keeps firstByteLatencyMs within [0, latencyMs] across all 10,000 demo logs', () => {
    const logs = dataset.logs();
    expect(logs.length).toBe(10_000);
    for (const row of logs) {
      expect(row.latencyMs).not.toBeNull();
      expect(row.firstByteLatencyMs).toBeGreaterThanOrEqual(0);
      expect(row.firstByteLatencyMs).toBeLessThanOrEqual(row.latencyMs!);
    }
  });
});
