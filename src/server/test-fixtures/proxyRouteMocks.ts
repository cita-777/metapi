import { vi } from 'vitest';
import { openTestDb } from './tempDb.js';

const mocks = vi.hoisted(() => ({
  tokenRouter: {
    selectChannel: vi.fn(),
    selectNextChannel: vi.fn(),
    recordSuccess: vi.fn(),
    recordFailure: vi.fn(),
  },
  insertProxyLog: vi.fn(),
  resolveUsage: vi.fn(),
}));

vi.mock('../services/tokenRouter.js', () => ({
  tokenRouter: mocks.tokenRouter,
  invalidateTokenRouterCache: vi.fn(),
}));
vi.mock('../services/proxyLogStore.js', () => ({ insertProxyLog: mocks.insertProxyLog }));
vi.mock('../services/proxyUsageFallbackService.js', () => ({ resolveProxyUsageWithSelfLogFallback: mocks.resolveUsage }));
vi.mock('../services/proxyBilling.js', () => ({
  resolveProxyLogBilling: async () => ({ estimatedCost: 0, billingDetails: null }),
}));
vi.mock('../services/alertService.js', () => ({ reportProxyAllFailed: vi.fn(), reportTokenExpired: vi.fn() }));
vi.mock('../services/routeRefreshWorkflow.js', async (importOriginal) => ({
  ...await importOriginal<typeof import('../services/routeRefreshWorkflow.js')>(),
  refreshModelsAndRebuildRoutes: vi.fn(),
}));

export const { tokenRouter, insertProxyLog, resolveUsage } = mocks;

export async function seedSelectedChannel(model: string, endpointUrls: string[]) {
  const { db, schema } = await openTestDb();
  const { insertAndGetById } = await import('../db/insertHelpers.js');
  const site = await insertAndGetById<typeof schema.sites.$inferSelect>({
    table: schema.sites,
    idColumn: schema.sites.id,
    values: { name: 'test-site', url: 'https://console.example.com', platform: 'new-api', status: 'active' },
    insertErrorMessage: '无法创建测试站点',
  });
  const account = await insertAndGetById<typeof schema.accounts.$inferSelect>({
    table: schema.accounts,
    idColumn: schema.accounts.id,
    values: {
      siteId: site.id, username: 'test-user', accessToken: '', apiToken: 'sk-test', status: 'active',
      checkinEnabled: false, extraConfig: JSON.stringify({ credentialMode: 'apikey' }),
    },
    insertErrorMessage: '无法创建测试账号',
  });
  await db.insert(schema.siteApiEndpoints).values(endpointUrls.map((url, sortOrder) => ({
    siteId: site.id, url, sortOrder, enabled: true,
  }))).run();
  tokenRouter.selectChannel.mockResolvedValue({
    channel: { id: 11, routeId: 22 }, site, account, tokenName: 'default', tokenValue: account.apiToken, actualModel: model,
  });
  return site;
}
