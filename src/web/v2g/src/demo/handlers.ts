import { http, HttpResponse } from 'msw';
import {
  isTokenRouteRegexPattern,
  matchesTokenRouteModelPattern,
  parseTokenRouteRegexPattern,
} from '../../../../shared/tokenRoutePatterns.js';
import { toPositiveInteger } from '../../../numberFormat';
import { isRecord } from '../../../valueHelpers';
import type { DemoDataset, DemoScope } from './dataset';
import { marketplace } from './fixtures/routes';
import { settings } from './fixtures/settings';
import { listUsageLogs } from './fixtures/usage';

export const DEMO_TOKEN = 'metapi-demo-session';
export const DEMO_READ_ONLY_MESSAGE = '演示模式只读，未保存任何修改';
export const DEMO_MISSING_MESSAGE = '演示模式未提供该接口的合成数据';

// 与开发服务器转发给后端的路径一致；同源的页面资源不在此列，照常加载。
const SERVER_PATH = /^\/(?:api|v1|monitor-proxy)(?:\/|$)|^\/healthz$/;

function scopeOf(request: Request): DemoScope {
  const scope = new URL(request.url).searchParams.get('scope');
  return scope === 'account' || scope === 'oauth' ? scope : 'all';
}

const notFound = (message: string) => HttpResponse.json({ message }, { status: 404 });

// 所有接口都只读合成数据；非 GET 请求统一拒绝，避免演示页面看起来保存成功。
export function createDemoHandlers(dataset: DemoDataset, origin: string) {
  const at = (path: string) => `${origin}${path}`;
  const generatedAt = new Date(dataset.now).toISOString();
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

    http.get(at('/api/sites'), () => HttpResponse.json(dataset.sites)),
    http.get(at('/api/accounts'), () => HttpResponse.json({ generatedAt, accounts: dataset.accounts })),
    http.get(at('/api/accounts/:id/models'), ({ params }) => {
      const models = dataset.accountModels(toPositiveInteger(Number(params.id)) ?? 0);
      return models ? HttpResponse.json(models) : notFound('连接不存在');
    }),
    http.get(at('/api/oauth/connections'), ({ request }) => {
      const query = new URL(request.url).searchParams;
      return HttpResponse.json({
        items: [], total: 0, limit: Number(query.get('limit') ?? 50), offset: Number(query.get('offset') ?? 0),
      });
    }),
    http.get(at('/api/account-tokens'), () => HttpResponse.json([])),
    http.get(at('/api/downstream-keys'), () => HttpResponse.json({ success: true, items: [] })),

    http.get(at('/api/stats/routing-insights'), ({ request }) => HttpResponse.json(dataset.insights(scopeOf(request)))),
    http.get(at('/api/stats/dashboard-resources'), ({ request }) =>
      HttpResponse.json(dataset.resourceSummary(scopeOf(request)))),
    http.get(at('/api/stats/resource-counts'), () => HttpResponse.json(dataset.resourceCounts)),
    http.get(at('/api/stats/proxy-logs'), ({ request }) =>
      HttpResponse.json(listUsageLogs(dataset.logs(), new URL(request.url).searchParams, generatedAt))),
    // 只接管数字 id；导出等其他子路径落到下方的未提供接口。
    http.get(at('/api/stats/proxy-logs/:id'), ({ params }) => {
      if (!/^\d+$/.test(String(params.id))) return undefined;
      const row = dataset.logs().find(log => log.id === Number(params.id));
      return row ? HttpResponse.json(row) : notFound('日志不存在');
    }),
    http.get(at('/api/stats/proxy-debug/traces'), () => HttpResponse.json({ items: [], total: 0 })),

    http.get(at('/api/routes'), () => HttpResponse.json(dataset.routes)),
    http.get(at('/api/routes/summary'), () => HttpResponse.json(dataset.routeSummaries)),
    http.get(at('/api/routes/defaults'), () => HttpResponse.json({ preset: 'balanced' })),
    // 与服务端 /api/routes/match-models 使用同一套模式匹配规则。
    http.get(at('/api/routes/match-models'), ({ request }) => {
      const pattern = new URL(request.url).searchParams.get('pattern') ?? '';
      if (isTokenRouteRegexPattern(pattern) && !parseTokenRouteRegexPattern(pattern).regex) {
        return HttpResponse.json({ matches: [], error: '无效或不支持的正则表达式' });
      }
      return HttpResponse.json({
        matches: dataset.models.filter(model => matchesTokenRouteModelPattern(model.name, pattern)).map(model => model.name),
      });
    }),
    http.get(at('/api/routes/:id/channels'), ({ params }) => {
      const route = dataset.routes.find(item => item.id === Number(params.id));
      return route ? HttpResponse.json(route.channels) : notFound('路由不存在');
    }),
    // 决策预览只计算不落库，是演示模式唯一放行的 POST。
    http.post(at('/api/routes/decision/route-wide/batch'), async ({ request }) => {
      const body: unknown = await request.json().catch(() => null);
      const ids = isRecord(body) && Array.isArray(body.routeIds) ? body.routeIds : [];
      const decisions = Object.fromEntries(ids.flatMap(id =>
        dataset.decisions[String(id)] ? [[String(id), dataset.decisions[String(id)]]] : []));
      return HttpResponse.json({ success: true, decisions });
    }),
    http.get(at('/api/models/marketplace'), ({ request }) => {
      const query = new URL(request.url).searchParams;
      const response = marketplace(dataset.models);
      const scope = query.get('scope') === 'known' ? 'known' : 'connected';
      return HttpResponse.json({
        ...response,
        meta: { ...response.meta, includePricing: query.get('includePricing') === '1', scope, generatedAt },
      });
    }),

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
