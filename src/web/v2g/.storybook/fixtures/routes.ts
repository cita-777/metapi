import { marketplace, routeFixture } from '@/demo/fixtures/routes';
import type { Scenario } from '@/demo/fixtures/scenarios';
import { sharesOf } from '@/pages/routes/weights';
import type { RouteDraftPreview } from '../../../api';
import { mockRequests } from './transport';

export function routes(scenario: Scenario) {
  const { model, record, catalogModel } = routeFixture(scenario);
  mockRequests({
    '/api/routes': () => [record],
    '/api/routes/defaults': () => ({ preset: 'balanced' }),
    '/api/routes/decision/route-wide/batch': () => ({ success: true, decisions: {} }),
    '/api/routes/preview': (_, body) => {
      const draft = body as RouteDraftPreview | undefined;
      const channels = draft?.route?.channels ?? record.channels;
      const enabled = channels.filter((entry) => entry.enabled);
      const top = Math.min(...enabled.map(({ priority }) => priority ?? 0));
      const shares = sharesOf(
        enabled.filter(({ priority }) => (priority ?? 0) === top)
          .map(({ id, weight }) => ({ id: String(id), weight: weight ?? 10 })),
        new Map(),
      );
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
        counts: {},
        channelIds,
      };
    },
    '/api/routes/match-models': () => ({ matches: [model] }),
    '/api/models/marketplace': () => marketplace([catalogModel]),
  }, '/api/routes', scenario, '路由详情读取失败');
}
