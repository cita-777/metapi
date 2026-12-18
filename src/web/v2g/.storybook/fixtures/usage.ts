import { listUsageLogs, usageLog } from '@/demo/fixtures/usage';
import { settings } from '@/demo/fixtures/settings';
import { generatedAt, type Scenario } from '@/demo/fixtures/scenarios';
import { mockRequests } from './transport';

export function usage(scenario: Scenario) {
  const logs = Array.from({ length: scenario === 'Empty' ? 0 : 120 }, (_, i) => usageLog(scenario, i));
  const path = '/api/stats/proxy-logs';
  mockRequests({
    [path]: params => listUsageLogs(logs, params),
    ...Object.fromEntries(logs.map(row => [`${path}/${row.id}`, () => row])),
    '/api/accounts': () => ({ generatedAt, accounts: [] }),
    '/api/sites': () => [],
    '/api/settings/runtime': () => settings,
    '/api/stats/proxy-debug/traces': () => ({ items: [], total: 0 }),
  }, path, scenario, '使用日志读取失败');
}
