import { getResponse } from 'msw';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { keySearchText, parseKeySearch } from '../pages/management/keySearch';
import { api, tokenTarget, type RoutingStrategy } from '../../../api';
import { getAuthToken, persistAuthSession } from '../../../authSession';
import { createDemoDataset } from './dataset';
import { createDemoHandlers, DEMO_MISSING_MESSAGE, DEMO_READ_ONLY_MESSAGE, DEMO_TOKEN } from './handlers';
import { settings } from './fixtures/settings';
import { demoBilling, DEMO_LOG_COUNT } from './traffic';

const ORIGIN = 'http://demo.test';
const NOW = Date.parse('2026-12-15T08:00:00.000Z');
const dataset = createDemoDataset(NOW, 'Asia/Shanghai');
let handlers: ReturnType<typeof createDemoHandlers>;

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
  handlers = createDemoHandlers(dataset, ORIGIN);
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
  it('模型目录刷新用同一任务订阅，缺失记录不推断成功', async () => {
    const { taskId } = await api.refreshModels();
    await expect(api.watchTask(taskId)).resolves.toMatchObject({ status: 'succeeded', result: { refresh: [] } });
    await expect(api.watchTask('missing')).rejects.toThrow('暂时无法确认任务结果');
  });


  it('演示凭据拒绝过期管理身份，不缓存也不回显错误输入', async () => {
    const marker = 'sk-synthetic-never-echo';
    for (const procedure of ['downstreamKeys.readSecret', 'accountTokens.readSecret']) {
      const url = '/api/trpc/' + procedure;
      const request = { method: 'POST', body: JSON.stringify({ id: 1, key: marker }) };
      const denied = await fetch(url, { ...request, headers: { authorization: 'Bearer old-session' } });
      expect(denied.status).toBe(401);
      expect(denied.headers.get('cache-control')).toBe('no-store');
      const invalid = await fetch(url, { ...request, headers: { authorization: 'Bearer ' + DEMO_TOKEN } });
      expect(invalid.status).toBe(400);
      expect(await invalid.text()).not.toContain(marker);
    }
  });

  it('serves the dashboard, resource lists and settings through the real api client', async () => {
    await expect(api.credentials.info()).resolves.toEqual({ masked: 'demo****' });
    await expect(api.settings.workspace()).resolves.toEqual({ workspaceName: settings.workspaceName });
    await expect(api.settings.read()).resolves.toMatchObject({ workspaceName: settings.workspaceName, protocolRoutingMode: 'default' });

    const sites = await api.listSites();
    const { accounts } = await api.listAccounts();
    expect(sites).toHaveLength(9);
    await expect(api.getSite(sites[0].id)).resolves.toEqual(sites[0]);
    expect((await fetch('/api/sites?view=management')).status).toBe(400);
    for (const path of ['accounts?view=management', 'accounts?refresh=1', 'oauth/providers?view=management',
      'oauth/connections?limit=01', 'oauth/connections?siteId=1&siteId=2']) {
      expect((await fetch('/api/' + path)).status, path).toBe(400);
    }
    const ordinary = await api.listAccounts({ includeOauth: false, refresh: true });
    expect(ordinary.accounts).toEqual(accounts.filter(account => !account.oauthProvider));
    expect(ordinary.sites.map(site => site.id)).toEqual(sites.map(site => site.id));
    await expect(api.patchSite(1, { scope: 'ordinary', name: 'edit' })).rejects.toMatchObject({ status: 405 });
    await expect(api.streamSiteProbe(1, { scope: 'all', siteScope: 'ordinary' }, vi.fn())).rejects.toThrow(DEMO_READ_ONLY_MESSAGE);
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
    expect((await api.search(marketplace.models[0].name)).models[0].name).toBe(marketplace.models[0].name);
    for (const model of marketplace.models) {
      expect(model.protocolCounts).toMatchObject({ chat: {}, messages: {}, responses: {}, gemini: {} });
      for (const counts of Object.values(model.protocolCounts!)) {
        expect(counts.supported + counts.unknown + counts.unsupported).toBe(model.accountCount);
      }
    }
  });

  it('pages through 10,000 generated usage logs with filters and details', async () => {
    const first = await api.getInsightLogs({ limit: 50, offset: 0 });
    expect(first.total).toBe(DEMO_LOG_COUNT);
    const from = new Date(Date.parse(first.snapshot.to) - 3600000).toISOString();
    const subset = await api.getInsightLogs({ ...first.snapshot, from, timezone: 'America/Los_Angeles' });
    const file = await api.exportInsightLogs(subset);
    expect(file).toMatchObject({ count: subset.total, currency: 'USD', timezone: subset.snapshot.timezone });
    expect(await file.blob.text()).toContain('estimatedCost');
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
    expect(failed.summary.successCount).toBe(0);
    expect(failed.statusCounts).toEqual(first.statusCounts);
    expect(failed.statusCounts.successCount).toBeGreaterThan(0);
    expect(await api.summarizeUsageLogs(failed.snapshot)).toEqual({ snapshot: failed.snapshot, summary: failed.summary });

    const detail = await api.getInsightLogDetail(first.items[3].id);
    expect(detail).toEqual({ ...first.items[3], billingDetails: demoBilling(first.items[3]) });
    await expect(api.getInsightLogDetail(DEMO_LOG_COUNT + 1)).rejects.toMatchObject({ status: 404 });
  });

  it('换通道的尝试可单独筛选和统计，没有客户端名称的请求也保留同一会话和最终结果', async () => {
    const { summary } = await api.getInsightLogs({ limit: 50, offset: 0 });
    expect(summary.retriedCount).toBeGreaterThan(0);
    const retried = await api.getInsightLogs({ status: 'retried', limit: 100, offset: 0 });
    expect(retried.total).toBe(summary.retriedCount);
    expect(retried.items.length).toBeGreaterThan(0);
    expect(retried.items.every((row) => row.status === 'retried' && row.terminationReason === 'upstream_error')).toBe(true);

    const logs = dataset.logs();
    expect(logs.every((row) => row.errorMessage?.includes(`[session:demo-${row.id - (row.retryCount ?? 0)}]`))).toBe(true);
    const index = logs.findIndex((row) => !row.clientFamily && row.retryCount === 1 && row.terminationReason === 'completed');
    expect(logs[index]?.status).toBe('success');
    expect(logs[index + 1]?.status).toBe('retried');
  });

  it('matches route models and previews decisions with the server pattern rules', async () => {
    await expect(api.routes.defaults()).resolves.toEqual({ preset: settings.defaultRoutePreset });
    const routes = await api.routes.list();
    expect(routes).toHaveLength(9);
    await expect(api.routes.summary()).resolves.toHaveLength(9);
    await expect(api.routes.choices()).resolves.toHaveLength(9);
    for (const accepted of [await api.routes.refreshAndRebuild(), await api.routes.refreshDecisions()]) {
      await expect(api.watchTask(accepted.taskId)).resolves.toMatchObject({ status: 'succeeded' });
    }
    await expect(api.routes.channels(routes[0].id)).resolves.toEqual(routes[0].channels);
    await expect(api.routes.channels(999)).rejects.toMatchObject({ status: 404 });

    await expect(api.routes.matchModels('nebula-chat-*')).resolves.toMatchObject({ matches: expect.arrayContaining(['nebula-chat-1', 'nebula-chat-6']) });
    await expect(api.routes.matchModels('re:^nebula-chat-[12]$')).resolves.toEqual({ matches: ['nebula-chat-1', 'nebula-chat-2'] });
    await expect(api.routes.matchModels('re:(')).resolves.toEqual({ matches: [], error: '无效或不支持的正则表达式' });

    const { decisions } = await api.routes.decisions({ routeIds: [1, 2, 999] });
    expect(Object.keys(decisions).sort()).toEqual(['1', '2', '999']);
    expect(decisions['999'].matched).toBe(false);
    const top = decisions['1'].candidates.filter(candidate => candidate.probability > 0);
    expect(top.reduce((sum, candidate) => sum + candidate.probability, 0)).toBeCloseTo(100, 0);
  });

  it('按编辑到一半的路由计算占比，不改动数据', async () => {
    const before = structuredClone(dataset.routes);
    const [route] = await api.routes.list();
    const [first, second, third] = route.channels.map(({ id, accountId, tokenId, sourceModel, priority, weight, enabled }) =>
      ({ id, accountId, tokenId, sourceModel, priority: priority ?? 0, weight: weight ?? 10, enabled: enabled === true }));
    const sharesOf = async (channels: (Omit<typeof first, 'id'> & { id: number | string })[], routingStrategy: RoutingStrategy = 'weighted') => {
      const { decision, channelIds, counts } = await api.routes.preview({
        model: route.modelPattern,
        iterations: 100,
        route: { id: route.id, modelPattern: route.modelPattern, routingStrategy, enabled: true, channels },
      });
      const shares = Object.fromEntries(decision.candidates.map(({ channelId, probability }) => [channelIds[channelId], probability]));
      return { shares, counts };
    };
    // 和服务端一样，权重先加 10 再分，写 0 也会分到。
    await expect(sharesOf([{ ...first, weight: 30 }, second, third])).resolves.toMatchObject({
      shares: { [first.id]: 66.67, [second.id]: 33.33, [third.id]: 0 },
    });
    await expect(sharesOf([{ ...first, weight: 0 }, { ...second, weight: 0 }])).resolves.toMatchObject({
      shares: { [first.id]: 50, [second.id]: 50 },
    });
    // 最优先的都停用以后，用下一档；还没有保存的通道也算在内。
    await expect(sharesOf([{ ...first, enabled: false }, { ...second, enabled: false }, third, { ...third, id: 'new' }])).resolves.toMatchObject({
      shares: { [first.id]: 0, [second.id]: 0, [third.id]: 50, new: 50 },
    });
    // 轮询和稳定优先都不看优先级，次数加起来正好是 100 次。
    await expect(sharesOf([first, second, third], 'round_robin')).resolves.toMatchObject({
      counts: { [first.id]: 34, [second.id]: 33, [third.id]: 33 },
    });
    await expect(sharesOf([first, third], 'stable_first')).resolves.toMatchObject({ counts: { [first.id]: 50, [third.id]: 50 } });
    await expect(sharesOf([{ ...first, enabled: false }])).resolves.toEqual({ shares: { [first.id]: 0 }, counts: {} });
    expect(dataset.routes).toEqual(before);
  });

  it('按服务端口径返回站点可用性、模型排行和站点趋势', async () => {
    const { siteAvailability, modelAnalysis } = await api.getDashboardInsights();
    expect(siteAvailability).toHaveLength(9);
    const logs = dataset.logs();
    const start = Date.parse(siteAvailability[0].buckets[0].startUtc);
    const recent = logs.filter(row => Date.parse(row.createdAt!) >= start);
    const requests = (site: { buckets: { totalRequests: number }[] }) => site.buckets.reduce((sum, bucket) => sum + bucket.totalRequests, 0);
    for (const site of siteAvailability) {
      expect(site.buckets).toHaveLength(24);
      expect(requests(site)).toBe(site.totalRequests);
      expect(site.totalRequests).toBe(recent.filter(row => row.siteId === site.siteId).length);
    }
    expect(modelAnalysis.callRanking).toHaveLength(9);

    const { distribution, trend } = await api.getSiteTrend(7);
    expect(trend).toHaveLength(7);
    expect(trend.at(-1)?.date).toBe('2026-12-15');
    const calls = trend.flatMap((day: { sites: Record<string, { calls: number }> }) => Object.values(day.sites))
      .reduce((sum: number, site: { calls: number }) => sum + site.calls, 0);
    expect(calls).toBe(modelAnalysis.callRanking.reduce((sum: number, model: { calls: number }) => sum + model.calls, 0));
    expect((await api.getSiteTrend(90)).trend).toHaveLength(90);
    await expect(api.getDashboardSummary()).resolves.toMatchObject({ totalAccounts: dataset.accounts.length });
    expect(distribution).toHaveLength(dataset.sites.length);
    await expect(api.listSites()).resolves.toEqual(dataset.sites);
  });

  it('签到记录支持筛选、分页和重试名单', async () => {
    const all = await api.listCheckinLogs({ limit: 100 });
    expect(all.items).toHaveLength(100);
    expect(all.total).toBe(105);
    expect(all.summary.success + all.summary.failed + all.summary.skipped).toBe(all.total);
    const latest = all.items.find(item => item.accountId === 5)!;
    expect(all.retryTargets).toEqual([{ accountId: 5, logId: latest.id, identityRevision: latest.identityRevision }]);
    expect(all.items.find(item => item.accountId === 4 && item.status === 'success')?.balanceReward).toBe(999999.99);
    const rest = await api.listCheckinLogs({ limit: 100, offset: 100 });
    expect(rest.retryTargets).toEqual(all.retryTargets);
    expect(new Set([...all.items, ...rest.items].map(item => item.id)).size).toBe(all.total);

    const { accounts } = await api.listAccounts();
    const participants = accounts.filter(account => account.checkinEnabled && account.capabilities.canCheckin);
    expect(new Set(all.items.map(item => item.accountId))).toEqual(new Set(participants.map(account => account.id)));

    const failed = await api.listCheckinLogs({ status: 'failed', accountId: 5, limit: 100 });
    expect(failed.total).toBeGreaterThan(0);
    expect(failed.items.every(item => item.status === 'failed' && item.accountId === 5)).toBe(true);
    const today = await api.listCheckinLogs({ from: '2026-12-14T16:00:00.000Z', to: '2026-12-15T16:00:00.000Z', limit: 100 });
    expect(today.total).toBe(participants.length);
    await expect(api.listCheckinLogs({ q: '人工验证', siteId: 7 })).resolves.toMatchObject({ summary: { success: 0, failed: 0, skipped: 7 } });
  });

  it('演示拒绝旧签到日志参数和重复字段，提交命令保持只读', async () => {
    for (const query of ['view=query', 'limit=1&limit=2', 'offset=-1', 'status=expired']) {
      const response = await fetch('/api/checkin/logs?' + query);
      expect(response.status).toBe(400);
      expect(await response.json()).toMatchObject({ code: 'BAD_REQUEST' });
    }
    await expect(api.checkin.trigger({})).rejects.toMatchObject({ status: 405, message: DEMO_READ_ONLY_MESSAGE });
    const { retryTargets } = await api.listCheckinLogs();
    await expect(api.checkin.trigger({ retryTargets })).rejects.toMatchObject({ status: 405, message: DEMO_READ_ONLY_MESSAGE });
    await expect(api.settings.save({ checkinScheduleMode: 'interval', checkinIntervalHours: 2 })).rejects.toMatchObject({ status: 405 });
  });

  it('公告和程序日志支持筛选，数量与未读数一致', async () => {
    const all = await api.getAnnouncementsQuery({ limit: 100 });
    const states = await Promise.all((['active', 'expired', 'dismissed'] as const).map(status => api.getAnnouncementsQuery({ status })));
    expect(states.map(page => page.total)).toEqual([6, 1, 1]);
    await expect(api.getAnnouncementsQuery({ read: false })).resolves.toMatchObject({ total: all.globalUnread });
    await expect(api.getAnnouncementsQuery({ siteId: 1, q: '维护' })).resolves.toMatchObject({ total: 1 });
    await expect(api.getAnnouncementDetail(all.items[0].id)).resolves.toEqual(all.items[0]);
    await expect(api.getAnnouncementDetail(999)).rejects.toMatchObject({ status: 404 });

    const events = await api.getEventsQuery({ limit: 25 });
    expect(events.items).toHaveLength(25);
    expect(events.total).toBe(dataset.events().length);
    const times = events.items.map(event => event.createdAt!);
    expect(times).toEqual([...times].sort().reverse());
    await expect(api.getUnreadCounts()).resolves.toEqual({ events: events.globalUnread, announcements: all.globalUnread });
    await expect(api.getEventsQuery({ read: false })).resolves.toMatchObject({ total: events.globalUnread });
    await expect(api.getEventsQuery({ type: 'site_notice' })).resolves.toMatchObject({ total: all.total });
    const errors = await api.getEventsQuery({ type: 'proxy', level: 'error', q: 'nebula-chat-' });
    expect(errors.total).toBeGreaterThan(0);
    expect(errors.items.every(event => event.type === 'proxy' && event.level === 'error')).toBe(true);
  });

  it('下游密钥的用量、趋势和汇总都来自使用日志', async () => {
    const items = await api.downstreamKeys.list();
    expect(items).toHaveLength(6);
    for (const key of items) {
      const logs = await api.getInsightLogs({ downstreamApiKeyId: key.id, limit: 1 });
      expect(key.usedRequests).toBe(logs.total);
      expect(key.lastUsedAt).toBe(logs.items[0]?.createdAt ?? null);
      expect(key.usedCost).toBeCloseTo(logs.summary.estimatedCost!, 2);
      const trend = await api.downstreamKeys.trend({ id: key.id, range: 'all', timeZone: 'America/New_York' });
      expect(trend.timeZone).toBe('America/New_York');
      expect(trend.buckets.reduce((sum, bucket) => sum + bucket.totalRequests, 0)).toBe(logs.total);
      expect(new Set(trend.buckets.map(bucket => new Date(bucket.startUtc!).toLocaleTimeString('en-GB', { timeZone: 'America/New_York' }))))
        .toEqual(new Set(logs.total ? ['00:00:00'] : []));
    }
    const hourly = await api.downstreamKeys.trend({ id: 1, range: '24h' });
    expect(hourly.buckets.length).toBeGreaterThan(1);
    expect(hourly.buckets.every(bucket => bucket.startUtc!.endsWith(':00:00.000Z'))).toBe(true);
    const lastDay = await api.downstreamKeys.summary({ range: '24h' });
    const summary = await api.downstreamKeys.summary({ range: 'all' });
    expect(lastDay.items.find(key => key.id === 1)?.rangeUsage.totalRequests).toBe(hourly.buckets.reduce((sum, bucket) => sum + bucket.totalRequests, 0));
    expect(summary.items.find(key => key.id === 1)?.rangeUsage.totalRequests).toBe(items[0].usedRequests);
    const ids = new Set(summary.items.map(key => key.id));
    expect(items.filter(key => !key.enabled && ids.has(key.id)).map(key => key.id)).toEqual([5]);
    const search = parseKeySearch('自动化');
    expect(items.filter(key => search.matches?.(keySearchText(key, new Map())) && ids.has(key.id)).map(key => key.id)).toEqual([2]);
    await expect(api.downstreamKeys.readSecret(1)).resolves.toContain('placeholder');
    await expect(api.downstreamKeys.trend({ id: 999, range: '24h' })).rejects.toMatchObject({ status: 404 });

    const clientOptions = await api.getUsageLogClients();
    for (const { key } of clientOptions) {
      expect((await api.getInsightLogs({ clientFamily: key, limit: 1 })).total).toBeGreaterThan(0);
    }
  });

  it('令牌、订阅账号与连接、路由通道互相对应', async () => {
    const { accounts } = await api.listAccounts();
    const tokens = await api.accountTokens.list();
    const withTokens = accounts.filter(account => account.credentialMode === 'session' && !account.oauthProvider);
    expect(new Set(tokens.map(token => token.accountId))).toEqual(new Set(withTokens.map(account => account.id)));
    expect((await api.accountTokens.list(1)).map(token => token.id)).toEqual([1, 2]);
    await expect(api.accountTokens.groups({ accountId: 1, expectedIdentityRevision: 1 })).resolves.toEqual(['default', 'vip']);
    await expect(api.accountTokens.groups({ accountId: 8, expectedIdentityRevision: 1 })).rejects.toMatchObject({ status: 400 });
    await expect(api.accountTokens.readSecret(tokenTarget(tokens.find(row => row.id === 1)!))).resolves.toContain('placeholder');
    const masked = tokens.find(token => token.valueStatus !== 'ready')!;
    await expect(api.accountTokens.readSecret(tokenTarget(masked))).rejects.toMatchObject({ status: 409 });
    const candidates = await api.getModelTokenCandidates();
    expect(Object.keys(candidates.modelsMissingTokenGroups)).toHaveLength(3);

    const oauth = await api.listOAuthConnections({ limit: 100, offset: 0 });
    expect(oauth.items.map(item => item.accountId)).toEqual([9, 6, 3]);
    expect(oauth.items.every(item => item.provider === accounts.find(account => account.id === item.accountId)?.oauthProvider)).toBe(true);
    await expect(api.listOAuthConnections({ accountId: 6, limit: 1 })).resolves.toMatchObject({ items: [{ accountId: 6 }], total: 1 });
    const { providers } = await api.listOAuthProviders();
    expect(providers.map(provider => provider.provider)).toEqual(expect.arrayContaining(oauth.items.map(item => item.provider)));
    expect((await api.getInsightLogs({ accessType: 'oauth', limit: 100 })).items.every(row => [3, 6, 9].includes(row.accountId!))).toBe(true);

    const routes = await api.routes.list();
    for (const channel of routes.flatMap(route => route.channels)) {
      const account = accounts.find(item => item.id === channel.accountId)!;
      expect(channel.site.platform).toBe(account.site.platform);
      expect(channel.account.oauthProvider).toBe(account.oauthProvider);
      expect(channel.token?.id).toBe(tokens.find(token => token.accountId === account.id && token.isDefault)?.id);
    }
  });

  it('系统页面、站点编辑和调试记录都能读取', async () => {
    await expect(api.backup.webdav()).resolves.toMatchObject({ config: { fileUrl: expect.stringContaining('.invalid/') } });
    await expect(api.database.state()).resolves.toMatchObject({ saved: null, restartRequired: false });
    const status = await api.updates.status();
    await expect(api.updates.health()).resolves.toMatchObject({ ready: true, version: status.currentVersion });
    await expect(api.monitor.settings()).resolves.toEqual({ ldohCookieConfigured: false, ldohCookieMasked: '' });
    const presets = await api.listCheckinPresets();
    const used = (await api.listCheckinLogs({ siteId: 7 })).items.map(item => item.presetId);
    expect(presets.map(preset => preset.id)).toEqual(expect.arrayContaining(used));
    await expect(api.sites.disabledModels(1)).resolves.toEqual({ siteId: 1, models: [] });
    expect((await api.sites.availableModels(1)).models).toHaveLength(3);
    await expect(api.sites.availableModels(999)).rejects.toMatchObject({ status: 404 });

    const { items } = await api.getProxyDebugTraces({ limit: 200 });
    expect(items).toHaveLength(3);
    await expect(api.getProxyDebugTraces({ limit: 1 })).resolves.toMatchObject({ items: [items[0]] });
    const detail = await api.getProxyDebugTraceDetail(items[0].id);
    expect(detail).toMatchObject({ trace: { requestedModel: items[0].requestedModel }, attempts: [{ attemptIndex: 0 }] });
  });

  it('签到时间没到时没有今天的记录，数据不会晚于当前时刻', () => {
    for (const [time, today] of [['2026-12-14T16:02:00.000Z', 0], ['2026-12-14T16:05:30.000Z', 5]] as const) {
      const early = createDemoDataset(Date.parse(time), 'Asia/Shanghai');
      expect(early.checkins().filter(item => early.clock.dayOf(Date.parse(item.createdAt!)) === '2026-12-15')).toHaveLength(today);
      const times = [...early.checkins(), ...early.events()].map(item => Date.parse(item.createdAt!));
      expect(Math.max(...times)).toBeLessThanOrEqual(early.now);
    }
  });

  it('夏令时切换当天仍按本地零点划分', () => {
    const { clock } = createDemoDataset(Date.parse('2026-11-02T12:00:00.000Z'), 'America/New_York');
    expect(clock.daily(3, 0).map(clock.iso)).toEqual(['2026-11-02T05:00:00.000Z', '2026-11-01T04:00:00.000Z', '2026-10-31T04:00:00.000Z']);
    expect(clock.iso(clock.startOfDay(Date.parse('2026-11-01T20:00:00.000Z')))).toBe('2026-11-01T04:00:00.000Z');
  });

  it('网址只用保留域名，密钥和令牌只有占位值', () => {
    const everything = JSON.stringify([
      dataset.sites, dataset.accounts, dataset.tokens, dataset.keys(), dataset.oauthConnections, dataset.routes,
      dataset.announcements(), dataset.events(), dataset.checkins(), dataset.traces(),
    ]);
    const hosts = [...everything.matchAll(/https?:\/\/([^/"\s\\]+)/g)].map(match => match[1]);
    expect(hosts.length).toBeGreaterThan(0);
    expect(hosts.filter(host => !host.endsWith('.invalid'))).toEqual([]);
    expect([...everything.matchAll(/sk-[\w-]+/g)].filter(([value]) => !/^sk-de?m?$/.test(value))).toEqual([]);
  });

  it('批量启停只影响本次演示会话，每把密钥只处理一次，找不到的单独报告', async () => {
    const keys = (await api.downstreamKeys.list());
    await expect(api.downstreamKeys.batch({ ids: [1, 2, 1, 999], action: 'disable' })).resolves.toEqual({
      outcomes: [{ id: 1, status: 'updated' }, { id: 2, status: 'updated' }, { id: 999, status: 'failed', code: 'not_found', message: '记录不存在' }],
    });
    await api.downstreamKeys.batch({ ids: [2], action: 'enable' });
    expect((await api.downstreamKeys.list()).slice(0, 2)).toMatchObject([
      { id: 1, enabled: false }, { id: 2, enabled: true },
    ]);
    expect(dataset.keys()).toEqual(keys);
  });

  it('批量分组、追加标签、重置用量和删除只改演示密钥副本', async () => {
    const keys = (await api.downstreamKeys.list());
    await api.downstreamKeys.batch({
      ids: [1, 2], action: 'updateMetadata', groupOperation: 'set', groupName: ' 新分组 ',
      tagOperation: 'append', tags: ['客户端', ' 测试 ', 'SDK', 'sdk'],
    });
    await api.downstreamKeys.batch({ ids: [1], action: 'resetUsage' });
    await api.downstreamKeys.batch({ ids: [2], action: 'updateMetadata', groupOperation: 'clear' });
    expect((await api.downstreamKeys.list()).slice(0, 2)).toMatchObject([
      { id: 1, groupName: '新分组', tags: ['客户端', '测试', 'SDK'], usedCost: 0, usedRequests: 0 },
      { id: 2, groupName: null, tags: ['脚本', '定时任务', '客户端', '测试', 'SDK'] },
    ]);
    await expect(api.downstreamKeys.batch({ ids: [1], action: 'delete' })).resolves.toEqual({
      outcomes: [{ id: 1, status: 'updated' }],
    });
    expect((await api.downstreamKeys.list()).some(key => key.id === 1)).toBe(false);
    await expect(api.downstreamKeys.readSecret(1)).rejects.toMatchObject({ status: 404 });
    expect(dataset.keys()).toEqual(keys);
    // 同一页面重新登录，不能沿用上次登录时修改过的密钥。
    persistAuthSession(undefined, DEMO_TOKEN);
    expect((await api.downstreamKeys.list())).toEqual(keys);
  });

  it('演示模式先校验整次操作，分组或标签无效时不写入其他字段', async () => {
    const keys = (await api.downstreamKeys.list());
    await expect(api.downstreamKeys.batch({
      ids: [1], action: 'updateMetadata', groupOperation: 'set', groupName: ' ', tagOperation: 'append', tags: ['测试'],
    })).rejects.toMatchObject({ status: 400, message: '请求参数无效' });
    await expect(api.downstreamKeys.batch({
      ids: [1], action: 'updateMetadata', groupOperation: 'clear', tagOperation: 'append', tags: [' '],
    })).rejects.toMatchObject({ status: 400, message: '请求参数无效' });
    expect((await api.downstreamKeys.list())).toEqual(keys);
  });

  it('演示不启动真实授权，查询合法会话编号时按公开契约报告会话不存在', async () => {
    await expect(api.startOAuthSession('codex', {})).rejects.toMatchObject({ status: 405 });
    await expect(api.getOAuthSession('00000000-0000-4000-8000-000000000001')).rejects.toMatchObject({
      status: 404, payload: { code: 'OAUTH_NOT_FOUND' },
    });
    await expect(api.getOAuthSession('unknown')).rejects.toMatchObject({ status: 400 });
    expect(getAuthToken()).toBe(DEMO_TOKEN);
  });

  it('rejects writes and unknown endpoints without dropping the demo session', async () => {
    await expect(api.patchSite(1, { scope: 'ordinary', name: 'x' })).rejects.toMatchObject({ status: 405, message: DEMO_READ_ONLY_MESSAGE });
    await expect(api.routes.setEnabled({ ids: [1], enabled: false })).rejects.toMatchObject({ status: 405, message: DEMO_READ_ONLY_MESSAGE });
    await expect(api.markRecordsRead('events', [1])).rejects.toMatchObject({ status: 405, message: DEMO_READ_ONLY_MESSAGE });
    const retired = await fetch('/api/stats/proxy-logs/export');
    expect(retired.status).toBe(501);
    expect(await retired.json()).toEqual({ message: DEMO_MISSING_MESSAGE });
    expect(getAuthToken()).toBe(DEMO_TOKEN);
  });

  it('answers auth info only for a bearer token and keeps other origins off the network', async () => {
    const anonymous = await getResponse(handlers, new Request(`${ORIGIN}/api/trpc/credentials.info`));
    expect(anonymous?.status).toBe(401);

    const invalid = await getResponse(handlers, new Request(`${ORIGIN}/api/trpc/credentials.info`, {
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
    expect(again.keys()).toEqual(dataset.keys());
    expect(again.checkins()).toEqual(dataset.checkins());
    expect(again.events()).toEqual(dataset.events());
    expect(again.history()).toEqual(dataset.history());
  });

  it('keeps firstByteLatencyMs within [0, latencyMs] for all demo logs with a channel', () => {
    const logs = dataset.logs();
    expect(logs).toHaveLength(DEMO_LOG_COUNT);
    for (const row of logs) {
      expect(row.latencyMs).not.toBeNull();
      if (row.channelId === null) {
        expect(row.firstByteLatencyMs).toBeNull();
        expect(row.httpStatus).toBe(503);
        continue;
      }
      expect(row.firstByteLatencyMs).toBeGreaterThanOrEqual(0);
      expect(row.firstByteLatencyMs).toBeLessThanOrEqual(row.latencyMs!);
    }
  });
});
