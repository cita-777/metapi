import { marketplace, routeFixture } from '@/demo/fixtures/routes';
import type { Scenario } from '@/demo/fixtures/scenarios';
import { sharesOf } from '@/pages/routes/weights';
import type { RouteDraftPreview } from '../../../api';
import { mockRequests } from './transport';

export function routes(scenario: Scenario) {
  const { model, record, catalogModel } = routeFixture(scenario);
  mockRequests({
    '/api/routes': () => [record],
    '/api/trpc/routes.defaults': () => ({ result: { data: { preset: 'balanced' } } }),
    '/api/routes/decision/route-wide/batch': () => ({ success: true, decisions: {} }),
    '/api/routes/preview': (_, body) => {
      const draft = body as RouteDraftPreview | undefined;
      const strategy = draft?.route?.routingStrategy ?? record.routingStrategy;
      const iterations = draft?.iterations ?? 1;
      const channels = draft?.route?.channels ?? record.channels;
      const enabled = channels.filter((entry) => entry.enabled);
      const counts: Record<string, number> = {};
      let shares = new Map<string, number>();
      if (strategy === 'weighted') {
        const top = Math.min(...enabled.map(({ priority }) => priority ?? 0));
        shares = sharesOf(
          enabled.filter(({ priority }) => (priority ?? 0) === top)
            .map(({ id, weight }) => ({ id: String(id), weight: weight ?? 10 })),
          new Map(),
        );
      } else if (enabled.length > 0) {
        // 合成站点都健康。稳定优先按顺位轮转，轮询按草稿顺序，最后不足一轮的从头分。
        if (strategy === 'stable_first') {
          enabled.sort((a, b) => (a.priority ?? 0) - (b.priority ?? 0) || (a.sortOrder ?? 0) - (b.sortOrder ?? 0));
        }
        const rounds = Math.floor(iterations / enabled.length);
        const remainder = iterations % enabled.length;
        enabled.forEach(({ id }, index) => {
          counts[String(id)] = rounds + (index < remainder ? 1 : 0);
          shares.set(String(id), 100 / enabled.length);
        });
      }
      const channelIds: Record<number, number | string> = {};
      const candidates = channels.map(({ id, enabled }, index) => {
        const channelId = typeof id === 'number' ? id : -(index + 1);
        channelIds[channelId] = id;
        return {
          channelId, eligible: enabled === true, reason: enabled ? '可用' : '通道禁用',
          probability: Math.round((shares.get(String(id)) ?? 0) * 100) / 100,
        };
      });
      const requestedModel = draft?.model ?? model;
      return {
        success: true,
        decision: { requestedModel, actualModel: requestedModel, matched: true, summary: [], candidates },
        iterations,
        counts,
        channelIds,
      };
    },
    '/api/routes/match-models': () => ({ matches: [model] }),
    '/api/models/marketplace': () => marketplace([catalogModel]),
  }, '/api/routes', scenario, '路由详情读取失败');
}
