import { accountIdSchema } from '../../../../shared/accountOperations.js';
import { adminAccountSchemas } from '../../../../shared/adminAccountSchemas.js';
import * as data from '../../../../shared/adminDataContract.js';
import { scopeSchema, siteStatsQuerySchema } from '../../../../shared/adminOverviewContract.js';
import { usageCsvHeader, usageCsvRow, wallClockFormatter } from '../../../../shared/usageCsv.js';
import { http, HttpResponse } from 'msw';
import { siteIdSchema } from '../../../../shared/siteOperations.js';
import { backgroundTaskEventSchema, backgroundTaskWatchSchema } from '../../../../shared/backgroundTaskEvents.js';
import { parseDistinctBatchIds } from '../../../../shared/numbers.js';
import {
  isTokenRouteRegexPattern,
  matchesTokenRouteModelPattern,
  parseTokenRouteRegexPattern,
} from '../../../../shared/tokenRoutePatterns.js';
import { routeDecisionsSchema, routePreviewPayloadSchema } from '../../../../shared/routingManagement.js';
import { getAuthSession } from '../../../authSession';
import { toPositiveInteger } from '../../../numberFormat';
import { asTrimmedString, isRecord } from '../../../valueHelpers';
import { countUnread, listAnnouncements, listCheckins, listEvents } from './activity';
import { listOauthConnections, oauthProviders, placeholderToken, tokenGroups } from './credentials';
import type { DemoDataset } from './dataset';
import { marketplace } from './fixtures/routes';
import { listUsageLogs } from './fixtures/usage';
import { previewRoute } from './fixtures/routeDecisions';
import {
  checkinPresets, clientOptions, databaseState, demoSettings, health, listTraces, monitorConfig, updateCenterStatus, webdavState,
} from './system';
import { demoBilling } from './traffic';
import { dashboardSummary, downstreamKeyValue, keyOverview, keySummary, keyTrend, siteTrend } from './usageStats';

export const DEMO_TOKEN = 'metapi-demo-session';
export const DEMO_READ_ONLY_MESSAGE = '演示模式只读，未保存任何修改';
export const DEMO_MISSING_MESSAGE = '演示模式未提供该接口的合成数据';

// 与开发服务器转发给后端的路径一致；同源的页面资源不在此列，照常加载。
const SERVER_PATH = /^\/(?:api|v1|monitor-proxy)(?:\/|$)|^\/healthz$/;

const rpc = (data: unknown) => HttpResponse.json({ result: { data } });
const inputOf = (request: Request): unknown => JSON.parse(paramsOf(request).get('input') ?? '{}');
const scopeOf = (request: Request) => scopeSchema.parse(inputOf(request)).scope;
const idInput = (request: Request) => {
  const input = inputOf(request);
  return isRecord(input) ? idOf(input.id) : 0;
};
function asParams(value: object) {
  return new URLSearchParams(Object.entries(value).map(([key, item]) => [key, String(item)]));
}

const paramsOf = (request: Request) => new URL(request.url).searchParams;
const idOf = (value: unknown) => toPositiveInteger(Number(value)) ?? 0;
const invalidSiteRequest = () => HttpResponse.json({ code: 'BAD_REQUEST', message: '请求参数无效' }, { status: 400 });
const notFound = (message: string) => HttpResponse.json({ message }, { status: 404 });

// 和管理 HTTP 一样只接受单值布尔或十进制整数，具体字段与范围交给各操作的 schema。
function accountQuery(request: Request) {
  const params = paramsOf(request);
  if (new Set(params.keys()).size !== params.size) return null;
  return Object.fromEntries(Array.from(params, ([key, value]) => [
    key, value === 'true' || value === 'false' ? value === 'true' : /^(?:0|[1-9]\d*)$/.test(value) ? Number(value) : value,
  ]));
}

// 密钥批量操作只在当前演示会话的副本上模拟，其他写入仍然拒绝。
export function createDemoHandlers(dataset: DemoDataset, origin: string, { live = false } = {}) {
  /** 演示页面里不断有新的调用。总数和图表仍按打开页面时的数据算。 */
  const recentLogs = () => (live ? [...dataset.arrivals(Date.now()), ...dataset.logs()] : dataset.logs());
  const at = (path: string) => `${origin}${path}`;
  const { clock } = dataset;
  const generatedAt = clock.iso(dataset.now);
  const settings = demoSettings(clock);
  let refreshNumber = 0;
  let decisionNumber = 0;
  const accountOf = (id: unknown) => dataset.accounts.find(item => item.id === idOf(id));
  // 站点与连接一一对应，编号相同。
  const siteModels = (request: Request, available: boolean) => {
    let raw: unknown;
    try { raw = JSON.parse(paramsOf(request).get('input') ?? 'null'); } catch { return invalidSiteRequest(); }
    const input = siteIdSchema.safeParse(raw);
    if (!input.success) return invalidSiteRequest();
    const site = dataset.accountModels(input.data.id);
    if (!site) return notFound('站点不存在');
    const models = available ? site.models.map(model => model.name) : [];
    return HttpResponse.json({ result: { data: { siteId: site.siteId, models } } });
  };
  let copy: { generation: number; items: ReturnType<DemoDataset['keys']> } | undefined;
  const keys = () => {
    const { generation } = getAuthSession();
    if (copy?.generation !== generation) copy = { generation, items: structuredClone(dataset.keys()) };
    return copy.items;
  };
  const keyOf = (id: unknown) => keys().find(item => item.id === idOf(id));
  return [
    // 任意非空令牌都视为演示会话，响应不回显输入内容。
    http.get(at('/api/settings/auth/info'), ({ request }) => {
      const token = request.headers.get('authorization')?.match(/^Bearer\s+(\S+)$/i)?.[1];
      return token
        ? HttpResponse.json({ masked: 'demo****' })
        : HttpResponse.json({ message: '缺少演示会话' }, { status: 401 });
    }),
    http.get(at('/api/settings/workspace'), () => HttpResponse.json({ workspaceName: settings.workspaceName })),
    http.get(at('/api/settings/runtime'), () => HttpResponse.json(settings)),

    http.get(at('/api/settings/database/runtime'), () => HttpResponse.json(databaseState)),
    http.get(at('/api/settings/backup/webdav'), () => HttpResponse.json(webdavState(clock))),
    http.get(at('/api/update-center/status'), () => HttpResponse.json(updateCenterStatus(clock))),
    http.get(at('/healthz'), () => HttpResponse.json(health)),
    http.get(at('/api/monitor/config'), () => HttpResponse.json(monitorConfig)),

    http.get(at('/api/sites'), ({ request }) =>
      paramsOf(request).size ? invalidSiteRequest() : HttpResponse.json(dataset.sites)),
    http.get(at('/api/sites/:id'), ({ request, params }) => {
      if (paramsOf(request).size || !/^[1-9]\d*$/.test(String(params.id))) return invalidSiteRequest();
      const site = dataset.sites.find(item => item.id === idOf(params.id));
      return site ? HttpResponse.json(site) : HttpResponse.json({ code: 'SITE_NOT_FOUND', message: '站点不存在' }, { status: 404 });
    }),
    http.get(at('/api/checkin-presets'), ({ request }) =>
      paramsOf(request).size ? invalidSiteRequest() : HttpResponse.json(checkinPresets)),
    http.get(at('/api/trpc/sites.disabledModels'), ({ request }) => siteModels(request, false)),
    http.get(at('/api/trpc/sites.availableModels'), ({ request }) => siteModels(request, true)),
    http.get(at('/api/accounts'), ({ request }) => {
      const parsed = adminAccountSchemas.listAccounts.query.safeParse(accountQuery(request));
      if (!parsed.success) return invalidSiteRequest();
      const accounts = dataset.accounts.filter(account => parsed.data.includeOauth !== false || !account.oauthProvider);
      return HttpResponse.json(adminAccountSchemas.listAccounts.response.parse({
        generatedAt,
        accounts: accounts.map(({ balance, balanceUsed, balanceConversion: _conversion, ...row }) =>
          ({ ...row, balanceUsd: balance, balanceUsedUsd: balanceUsed ?? null, todaySpendUsd: null })),
        sites: dataset.sites.map(({ id, name, url, platform, status, oauthAccountCount }) =>
          ({ id, name, url, platform, status, oauthAccountCount })),
      }));
    }),
    http.get(at('/api/trpc/accounts.balanceConversions'), () => HttpResponse.json({ result: { data: [] } })),
    http.get(at('/api/trpc/accounts.models'), ({ request }) => {
      let raw: unknown;
      try { raw = JSON.parse(paramsOf(request).get('input') ?? 'null'); } catch { return invalidSiteRequest(); }
      const input = accountIdSchema.safeParse(raw);
      if (!input.success) return invalidSiteRequest();
      const models = dataset.accountModels(input.data.id);
      return models ? HttpResponse.json({ result: { data: models } }) : notFound('连接不存在');
    }),
    http.get(at('/api/oauth/providers'), ({ request }) => paramsOf(request).size
      ? invalidSiteRequest() : HttpResponse.json(adminAccountSchemas.listOAuthProviders.response.parse(oauthProviders))),
    http.get(at('/api/oauth/connections'), ({ request }) => {
      const parsed = adminAccountSchemas.listOAuthConnections.query.safeParse(accountQuery(request));
      if (!parsed.success) return invalidSiteRequest();
      return HttpResponse.json(adminAccountSchemas.listOAuthConnections.response.parse(listOauthConnections(dataset.oauthConnections, parsed.data)));
    }),

    http.get(at('/api/account-tokens'), ({ request }) => {
      const accountId = paramsOf(request).get('accountId');
      return HttpResponse.json(accountId ? dataset.tokens.filter(token => token.accountId === Number(accountId)) : dataset.tokens);
    }),
    http.get(at('/api/account-tokens/groups/:accountId'), ({ params }) => {
      const account = accountOf(params.accountId);
      if (!account) return notFound('账号不存在');
      const groups = tokenGroups(dataset.tokens, account);
      return groups
        ? HttpResponse.json({ success: true, groups })
        : HttpResponse.json({ success: false, message: '该连接不支持拉取账号令牌分组' }, { status: 400 });
    }),
    http.get(at('/api/account-tokens/:id/value'), ({ params }) => {
      const token = dataset.tokens.find(item => item.id === idOf(params.id));
      if (!token) return notFound('令牌不存在');
      return token.valueStatus === 'ready'
        ? HttpResponse.json({ success: true, id: token.id, name: token.name, token: placeholderToken(token.id), tokenMasked: token.tokenMasked })
        : HttpResponse.json({ success: false, message: '当前仅保存了脱敏令牌，无法复制' }, { status: 409 });
    }),
    http.get(at('/api/trpc/catalog.candidates'), () => rpc(dataset.tokenCandidates)),

    http.get(at('/api/downstream-keys'), () => HttpResponse.json({ success: true, items: keys() })),
    http.post(at('/api/downstream-keys/batch'), async ({ request }) => {
      // 读取请求正文时可能重新登录，只能写入收到请求时的副本。
      const items = keys();
      const body: unknown = await request.json().catch(() => null);
      if (!isRecord(body)) return undefined;
      const action = asTrimmedString(body.action);
      if (!['enable', 'disable', 'delete', 'resetUsage', 'updateMetadata'].includes(action)) return undefined;
      if (!Array.isArray(body.ids) || !body.ids.length || body.ids.some(id => !Number.isInteger(id) || id <= 0)) {
        return HttpResponse.json({ success: false, message: '密钥 ID 列表无效，应为正整数数组' }, { status: 400 });
      }
      const groupOperation = asTrimmedString(body.groupOperation) || 'keep';
      const tagOperation = asTrimmedString(body.tagOperation) || 'keep';
      const group = asTrimmedString(body.groupName).slice(0, 64);
      const tags = new Map<string, string>();
      if (action === 'updateMetadata') {
        if (!['keep', 'set', 'clear'].includes(groupOperation)) {
          return HttpResponse.json({ success: false, message: '分组操作类型无效' }, { status: 400 });
        }
        if (!['keep', 'append'].includes(tagOperation)) {
          return HttpResponse.json({ success: false, message: '标签操作类型无效' }, { status: 400 });
        }
        if (groupOperation === 'set' && !group) {
          return HttpResponse.json({ success: false, message: '设置分组时必须填写分组名称' }, { status: 400 });
        }
        const values = Array.isArray(body.tags) ? body.tags : asTrimmedString(body.tags).split(/[\r\n,，]+/);
        for (const value of values) {
          const tag = asTrimmedString(value).slice(0, 32);
          if (tag && !tags.has(tag.toLowerCase())) tags.set(tag.toLowerCase(), tag);
          if (tags.size === 20) break;
        }
        if (tagOperation === 'append' && !tags.size) {
          return HttpResponse.json({ success: false, message: '追加标签时至少填写一个标签' }, { status: 400 });
        }
      }
      const successIds: number[] = [];
      const failedItems: { id: number; message: string }[] = [];
      for (const id of parseDistinctBatchIds(body.ids)) {
        const index = items.findIndex(item => item.id === id);
        const key = items[index];
        if (!key) {
          failedItems.push({ id, message: 'API key 不存在' });
          continue;
        }
        if (action === 'delete') {
          items.splice(index, 1);
        } else {
          if (action === 'resetUsage') {
            key.usedCost = 0;
            key.usedRequests = 0;
          } else if (action === 'updateMetadata') {
            if (groupOperation === 'set') key.groupName = group;
            if (groupOperation === 'clear') key.groupName = null;
            if (tagOperation === 'append') {
              key.tags = [...new Map([...key.tags, ...tags.values()].map(tag => [tag.toLowerCase(), tag])).values()];
            }
          } else {
            key.enabled = action === 'enable';
          }
          key.updatedAt = generatedAt;
        }
        successIds.push(id);
      }
      return HttpResponse.json({ success: true, successIds, failedItems });
    }),
    http.get(at('/api/downstream-keys/summary'), ({ request }) =>
      HttpResponse.json(keySummary(keys(), dataset.logs(), paramsOf(request), dataset.now))),
    http.get(at('/api/downstream-keys/:id/value'), ({ params }) => {
      const key = keyOf(params.id);
      return key ? HttpResponse.json(downstreamKeyValue(key)) : notFound('密钥不存在');
    }),
    http.get(at('/api/downstream-keys/:id/overview'), ({ params }) => {
      const key = keyOf(params.id);
      return key ? HttpResponse.json(keyOverview(key, dataset.logs(), dataset.now)) : notFound('密钥不存在');
    }),
    http.get(at('/api/downstream-keys/:id/trend'), ({ params, request }) => {
      const key = keyOf(params.id);
      return key ? HttpResponse.json(keyTrend(key, dataset.logs(), paramsOf(request), clock)) : notFound('密钥不存在');
    }),

    http.get(at('/api/checkin/logs'), ({ request }) => HttpResponse.json(listCheckins(dataset.checkins(), paramsOf(request)))),
    http.post(at('/api/trpc/messages.events'), async ({ request }) =>
      rpc(listEvents(dataset.events(), asParams(data.eventQuerySchema.parse(await request.json()))))),
    http.get(at('/api/trpc/messages.unread'), () => rpc({
      events: countUnread(dataset.events()), announcements: dataset.announcements().filter(row => !row.readAt).length,
    })),
    http.post(at('/api/trpc/messages.announcements'), async ({ request }) =>
      rpc(listAnnouncements(dataset.announcements(), asParams(data.announcementQuerySchema.parse(await request.json())), dataset.now))),
    http.get(at('/api/trpc/messages.announcement'), ({ request }) => {
      const id = idInput(request);
      const item = dataset.announcements().find(row => row.id === id);
      return item ? rpc(item) : notFound('公告不存在');
    }),
    http.get(at('/api/trpc/dashboard.summary'), () => rpc(dashboardSummary(dataset))),
    http.get(at('/api/trpc/dashboard.history'), () => rpc(dataset.history())),
    http.get(at('/api/trpc/dashboard.sites'), ({ request }) => {
      const { days } = siteStatsQuerySchema.parse(inputOf(request));
      const distribution = dataset.sites.map(({ id, name, platform }) => ({
        siteId: id, siteName: name, platform, accountCount: 1, totalBalance: accountOf(id)?.balance ?? 0,
        totalSpend: dataset.logs().reduce((sum, row) => sum + (row.siteId === id ? row.estimatedCost ?? 0 : 0), 0),
      }));
      return rpc({ distribution, trend: siteTrend(dataset.logs(), days, clock) });
    }),
    http.get(at('/api/trpc/dashboard.routing'), ({ request }) => rpc(dataset.insights(scopeOf(request)))),
    http.get(at('/api/trpc/dashboard.resources'), ({ request }) => rpc(dataset.resourceSummary(scopeOf(request)))),
    http.get(at('/api/trpc/dashboard.counts'), () => rpc(dataset.resourceCounts)),
    http.get(at('/api/trpc/usage.clients'), () => rpc(clientOptions)),
    http.post(at('/api/trpc/usage.page'), async ({ request }) =>
      rpc(listUsageLogs(recentLogs(), data.usageLogQuerySchema.parse(await request.json()), live ? Date.now() : dataset.now))),
    http.post(at('/api/trpc/usage.summary'), async ({ request }) => {
      const { snapshot, summary } = listUsageLogs(recentLogs(), data.usageLogFilterSchema.parse(await request.json()), live ? Date.now() : dataset.now);
      return rpc({ snapshot, summary });
    }),
    http.post(at('/api/trpc/usage.export'), async ({ request }) => {
      const input = data.usageLogExportSchema.safeParse(await request.json());
      const reject = () => HttpResponse.json({ message: '请缩小日期范围后导出' }, { status: 422 });
      if (!input.success) return reject();
      const { limit = data.USAGE_LOG_EXPORT_LIMIT, ...filter } = input.data;
      const { items, total, snapshot } = listUsageLogs(recentLogs(), { ...filter, limit }, live ? Date.now() : dataset.now);
      const { to, maxId, timezone } = snapshot;
      const from = snapshot.from ?? items.at(-1)?.createdAt ?? new Date(Date.parse(to) - data.USAGE_LOG_EXPORT_WINDOW_MS).toISOString();
      if (total > limit || Date.parse(to) - Date.parse(from) > data.USAGE_LOG_EXPORT_WINDOW_MS) return reject();
      const format = wallClockFormatter(timezone, { includeOffset: true });
      const csv = items.reverse().map(log => usageCsvRow(log, format(new Date(log.createdAt!))));
      return new HttpResponse(usageCsvHeader + csv.join(''), { headers: {
        'content-type': 'text/csv; charset=utf-8', 'x-export-from': from, 'x-export-to': to, 'x-export-timezone': timezone,
        'x-export-count': String(total), 'x-export-limit': String(limit), 'x-export-maximum-id': String(maxId), 'x-export-currency': 'USD',
      } });
    }),
    http.get(at('/api/trpc/usage.detail'), ({ request }) => {
      const id = idInput(request);
      const row = recentLogs().find(log => log.id === id);
      return row ? rpc({ ...row, billingDetails: demoBilling(row) }) : notFound('日志不存在');
    }),
    http.get(at('/api/trpc/usage.traces'), ({ request }) => {
      const input = inputOf(request);
      return rpc(listTraces(dataset.traces(), asParams(isRecord(input) ? input : {})));
    }),
    http.get(at('/api/trpc/usage.trace'), ({ request }) => {
      const id = idInput(request);
      const detail = dataset.traces().find(item => item.trace.id === id);
      return detail ? rpc(detail) : notFound('调试记录不存在');
    }),
    http.post(at('/api/trpc/search'), async ({ request }) => {
      const { query, limit = 20 } = data.globalSearchQuerySchema.parse(await request.json());
      const matches = (...values: Array<string | null>) => values.some(value => value?.toLowerCase().includes(query.toLowerCase()));
      const size = Math.min(Math.ceil(limit / 6), 10);
      const result: data.GlobalSearchResult = {
        sites: dataset.sites.filter(s => matches(s.name, s.url)).slice(0, size).map(({ id, name, url }) => ({ id, name, url })),
        accounts: dataset.accounts.filter(a => matches(a.username, a.displayName, a.site.name)).slice(0, size).map(a => ({
          id: a.id, username: a.username, displayName: a.displayName, balance: a.balance, status: a.status,
          isOauth: !!a.oauthProvider, segment: a.credentialMode === 'apikey' ? 'apikey' : 'session', site: { name: a.site.name },
        })),
        accountTokens: dataset.tokens.filter(t => matches(t.name, t.site.name)).slice(0, size).map(t => ({
          id: t.id, accountId: t.accountId, name: t.name, tokenGroup: t.tokenGroup, site: { name: t.site.name },
          account: { username: t.account.username, segment: accountOf(t.accountId)?.credentialMode === 'apikey' ? 'apikey' : 'session' },
        })),
        models: dataset.models.filter(m => matches(m.name)).slice(0, size).map(m => ({
          name: m.name, accountCount: m.accountCount, tokenCount: m.tokenCount, siteCount: new Set(m.accounts.map(a => a.site)).size,
        })),
        proxyLogs: recentLogs().filter(log => matches(log.modelRequested)).slice(0, size)
          .map(({ id, modelRequested, status, latencyMs, createdAt }) => ({ id, modelRequested, status, latencyMs, createdAt })),
        checkinLogs: dataset.checkins().flatMap(item => item.accountId && matches(item.message) ? [{
          id: item.id, accountId: item.accountId, status: item.status, message: item.message, createdAt: item.createdAt,
          account: { username: item.accountName },
        }] : []).slice(0, size),
      };
      return rpc(result);
    }),

    http.get(at('/api/trpc/routes.list'), () => HttpResponse.json({ result: { data: dataset.routes } })),
    http.get(at('/api/trpc/routes.summary'), () => HttpResponse.json({ result: { data: dataset.routeSummaries } })),
    http.get(at('/api/trpc/routes.choices'), () => HttpResponse.json({ result: {
      data: dataset.routes.map(({ id, modelPattern, displayName }) => ({ id, modelPattern, displayName })),
    } })),
    http.get(at('/api/trpc/routes.defaults'), () => HttpResponse.json({ result: { data: { preset: settings.defaultRoutePreset } } })),
    http.post(at('/api/trpc/routes.matchModels'), async ({ request }) => {
      const pattern = await request.json();
      if (typeof pattern !== 'string') return new HttpResponse(null, { status: 400 });
      const data = isTokenRouteRegexPattern(pattern) && !parseTokenRouteRegexPattern(pattern).regex
        ? { matches: [], error: '无效或不支持的正则表达式' }
        : { matches: dataset.models.filter(model => matchesTokenRouteModelPattern(model.name, pattern)).map(model => model.name) };
      return HttpResponse.json({ result: { data } });
    }),
    http.get(at('/api/trpc/routes.channels'), ({ request }) => {
      const route = dataset.routes.find(item => item.id === Number(paramsOf(request).get('input')));
      return route ? HttpResponse.json({ result: { data: route.channels } }) : notFound('路由不存在');
    }),
    http.post(at('/api/trpc/routes.decisions'), async ({ request }) => {
      const parsed = routeDecisionsSchema.safeParse(await request.json());
      if (!parsed.success) return new HttpResponse(null, { status: 400 });
      const decisions = Object.fromEntries(parsed.data.routeIds.map(id => [id, dataset.decisions[String(id)] ?? {
        requestedModel: `route:${id}`, actualModel: `route:${id}`, matched: false, summary: [], candidates: [],
      }]));
      return HttpResponse.json({ result: { data: { decisions } } });
    }),
    http.post(at('/api/trpc/routes.preview'), async ({ request }) => {
      const parsed = routePreviewPayloadSchema.safeParse(await request.json());
      if (!parsed.success) return new HttpResponse(null, { status: 400 });
      return HttpResponse.json({ result: { data: previewRoute(dataset, parsed.data, generatedAt) } });
    }),
    http.post(at('/api/trpc/routes.refreshAndRebuild'), () =>
      HttpResponse.json({ result: { data: { taskId: 'demo-models-' + ++refreshNumber, reused: false } } })),
    http.post(at('/api/trpc/routes.refreshDecisions'), () =>
      HttpResponse.json({ result: { data: { taskId: 'demo-decisions-' + ++decisionNumber, reused: false } } })),
    http.get(at('/api/trpc/tasks.watch'), ({ request }) => {
      if (!request.headers.get('authorization')?.match(/^Bearer\s+\S+$/i)) return new HttpResponse(null, { status: 401 });
      let raw: unknown;
      try { raw = JSON.parse(paramsOf(request).get('input') ?? '{}'); } catch { return new HttpResponse(null, { status: 400 }); }
      const input = backgroundTaskWatchSchema.safeParse(raw);
      if (!input.success) return new HttpResponse(null, { status: 400 });
      const { taskId } = input.data;
      const number = /^demo-models-([1-9]\d*)$/.exec(taskId)?.[1];
      const decision = /^demo-decisions-([1-9]\d*)$/.exec(taskId)?.[1];
      const found = decision ? Number(decision) <= decisionNumber : number && Number(number) <= refreshNumber;
      const event = backgroundTaskEventSchema.parse(found ? {
        type: 'snapshot', logs: [], logGap: false,
        snapshot: {
          id: taskId, revision: 3, type: decision ? 'route-decision.refresh' : 'model-refresh', title: '', status: 'succeeded',
          message: '', warning: null, error: null, result: decision ? { exactModelCount: dataset.routes.length, wildcardRouteCount: 0 } : { refresh: [] },
          createdAt: generatedAt, startedAt: generatedAt, updatedAt: generatedAt, finishedAt: generatedAt,
          firstLogSeq: null, lastLogSeq: 0, logsTruncated: false,
        },
      } : { type: 'not_found', taskId });
      return new HttpResponse('event: connected\ndata: {}\n\ndata: ' + JSON.stringify(event) + '\n\nevent: return\ndata: \n\n',
        { headers: { 'content-type': 'text/event-stream' } });
    }),
    http.get(at('/api/trpc/catalog.models'), () => rpc(marketplace(dataset.models))),
    http.post(at('/api/trpc/catalog.refresh'), () => rpc({ taskId: 'demo-models-' + ++refreshNumber, reused: false })),

    // 保留同源静态资源加载，其他来源（例如品牌图标 CDN）和未覆盖的接口不转发。
    http.all('*', ({ request }) => {
      const url = new URL(request.url);
      if (url.origin !== origin) return new HttpResponse(null, { status: 404 });
      if (!SERVER_PATH.test(url.pathname)) return undefined;
      return request.method === 'GET'
        ? HttpResponse.json({ message: DEMO_MISSING_MESSAGE }, { status: 501 })
        : HttpResponse.json({ message: DEMO_READ_ONLY_MESSAGE }, { status: 405 });
    }),
  ];
}
