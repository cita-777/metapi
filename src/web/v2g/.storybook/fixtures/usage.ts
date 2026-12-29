import { usageLogFilterSchema, usageLogQuerySchema } from '../../../../shared/adminDataContract.js';
import { listUsageLogs, usageLog } from '@/demo/fixtures/usage';
import { settings } from '@/demo/fixtures/settings';
import { generatedAt, type Scenario } from '@/demo/fixtures/scenarios';
import { mockRequests } from './transport';

export function usage(scenario: Scenario) {
  const logs = Array.from({ length: scenario === 'Empty' ? 0 : 120 }, (_, i) => usageLog(scenario, i));
  const path = '/api/trpc/usage.page';
  mockRequests({
    [path]: (_, body) => ({ result: { data: listUsageLogs(logs, usageLogQuerySchema.parse(body)) } }),
    '/api/trpc/usage.clients': () => ({ result: { data: [] } }),
    '/api/trpc/usage.summary': (_, body) => {
      const { snapshot, summary } = listUsageLogs(logs, usageLogFilterSchema.parse(body));
      return { result: { data: { snapshot, summary } } };
    },
    '/api/trpc/usage.detail': params => {
      const { id } = JSON.parse(params.get('input') ?? '{}');
      return { result: { data: { ...logs.find(row => row.id === id), billingDetails: null } } };
    },
    '/api/accounts': () => ({ generatedAt, accounts: [], sites: [] }),
    '/api/sites': () => [],
    '/api/trpc/downstreamKeys.list': () => ({ result: { data: [] } }),
    '/api/trpc/settings.read': () => ({ result: { data: settings } }),
    '/api/trpc/usage.traces': () => ({ result: { data: { items: [] } } }),
  }, path, scenario, '使用日志读取失败');
}
