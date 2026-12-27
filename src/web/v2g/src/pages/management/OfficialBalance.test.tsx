// @vitest-environment jsdom
import { screen } from '@testing-library/react';
import { expect, it } from 'vitest';
import { renderPage, server, setupPageTests } from '@/testing/page';
import { account, site } from '@/testing/records';
import SitesPage from '../SitesPage';

setupPageTests();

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
