// @vitest-environment jsdom
import { fireEvent, screen, within } from '@testing-library/react';
import { expect, it } from 'vitest';
import { renderPage, server, setupPageTests } from '@/testing/page';
import { account, site } from '@/testing/records';
import SitesPage from '../SitesPage';
import './ConnectionEditor';

setupPageTests();

it('新版余额初始化失败时说明连接已保存，模型成功不提示重新发现', async () => {
  const warning = '连接已保存，余额刷新失败（HTTP 429），请稍后再试';
  const vendor = site({ name: 'DeepSeek', platform: 'openai', url: 'https://api.deepseek.com', connectionModes: ['apikey'] });
  server.on({
    'GET /api/sites': [vendor], 'GET /api/accounts': { accounts: [] },
    'POST /api/accounts': { success: true, id: 2, identityRevision: 1, queued: true, jobId: 'init-2' },
    'POST /api/accounts/2/models/manual': { success: true },
    'GET /api/tasks/init-2': { task: { status: 'succeeded', result: {
      refreshedModels: true, rebuiltRoutes: true, refreshedBalance: false,
      coverageRefresh: { refresh: [{ accountId: 2, status: 'success', modelCount: 1 }], rebuild: null, balance: { success: false, error: warning } },
    } } },
  });
  renderPage(<SitesPage />, { path: '/sites?connect=1' });
  const dialog = within(await screen.findByRole('dialog', { name: '添加连接' }));
  fireEvent.change(dialog.getByLabelText(/^API Key/), { target: { value: 'example-key' } });
  fireEvent.click(dialog.getByRole('button', { name: '添加连接' }));
  await screen.findByText(warning);
  expect(screen.queryByText(/^连接已添加/)).toBeNull();
  expect(server.requests('POST /api/accounts')).toHaveLength(1);
});

it.each([375, 1440])('新版 %i 宽度显示美元和本次折算明细，不显示累计消费', async (width) => {
  const vendor = site({ name: 'Kimi', platform: 'claude', url: 'https://api.moonshot.cn/anthropic' });
  server.on({
    'GET /api/sites': [vendor],
    'GET /api/accounts': { accounts: [account({
      site: vendor, displayName: '测试连接', balance: -1.5, balanceConversion: { cny: -10.5, cnyPerUsd: 7 },
      capabilities: { canRefreshBalance: true, canCheckin: false, proxyOnly: false },
    })] },
  });
  renderPage(<SitesPage />, { path: '/sites', width });
  expect(await screen.findByText(/按设置汇率折算/)).toBeTruthy();
  expect(screen.getByText(/-10.5 CNY/).textContent).toContain('7');
  expect(screen.getByTitle('-$1.5').textContent).toBe('-$1.50');
  expect(screen.queryByText(/累计消费/)).toBeNull();
});
