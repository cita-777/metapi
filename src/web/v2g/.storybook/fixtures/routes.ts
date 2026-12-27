import { marketplace, routeFixture } from '@/demo/fixtures/routes';
import type { Scenario } from '@/demo/fixtures/scenarios';
import { mockRequests } from './transport';

export function routes(scenario: Scenario) {
  const { model, record, catalogModel } = routeFixture(scenario);
  mockRequests({
    '/api/routes': () => [record],
    '/api/routes/defaults': () => ({ preset: 'balanced' }),
    '/api/routes/decision/route-wide/batch': () => ({ success: true, decisions: {} }),
    '/api/routes/preview': () => ({
      success: true,
      decision: {
        requestedModel: model, actualModel: model, matched: true, summary: [],
        candidates: record.channels.map(({ id, priority }) => ({
          channelId: id, eligible: true, probability: priority === 0 ? 50 : 0,
        })),
      },
      counts: {},
      channelIds: Object.fromEntries(record.channels.map(({ id }) => [id, id])),
    }),
    '/api/routes/match-models': () => ({ matches: [model] }),
    '/api/models/marketplace': () => marketplace([catalogModel]),
  }, '/api/routes', scenario, '路由详情读取失败');
}
