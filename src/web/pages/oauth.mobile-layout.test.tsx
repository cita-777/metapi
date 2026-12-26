// @vitest-environment jsdom
import { readFileSync } from 'node:fs';
import { act } from 'react';
import { expect, it, vi } from 'vitest';
import { buttonByText, installStylesheet, renderPage, resizeViewport } from '../test-utils/renderer.js';
import OAuthManagement from './OAuthManagement.js';

const stylesheet = readFileSync('src/web/index.css', 'utf8');

vi.mock('../api.js', () => ({
  api: {
    getManagementSites: async () => [],
    getOAuthProviders: async () => ({ providers: [] }),
    getOAuthConnections: async () => ({ items: [{
      accountId: 7, provider: 'codex', email: 'demo@example.com', modelCount: 2, status: 'healthy',
    }] }),
  },
}));

it('桌面连接表可以聚焦和横向滚动，手机卡片保留连接操作和筛选入口', async () => {
  installStylesheet(stylesheet);
  const page = await renderPage(<OAuthManagement />);
  const region = page.querySelector<HTMLElement>('[role="region"][aria-label="OAuth 连接表格"]')!;
  expect(region.tabIndex).toBe(0);
  region.focus();
  expect(document.activeElement).toBe(region);
  expect(getComputedStyle(region).overflowX).toBe('auto');
  const row = region.querySelector('tbody tr')!;
  expect(row.textContent).toContain('demo@example.com');
  expect(getComputedStyle(buttonByText(row, '刷新额度').parentElement!).flexWrap).toBe('wrap');
  expect(getComputedStyle(buttonByText(page, '列设置').closest('.oauth-toolbar-actions')!).flexWrap).toBe('wrap');

  await resizeViewport(390);
  expect(page.querySelector('table')).toBeNull();
  const card = page.querySelector('.mobile-card')!;
  expect(card.textContent).toContain('demo@example.com');
  expect(buttonByText(card, '刷新额度').disabled).toBe(false);
  const trigger = buttonByText(page, '筛选与操作');
  expect(buttonByText(trigger.parentElement!, '新建 OAuth 连接').disabled).toBe(false);
  await act(async () => trigger.click());
  expect(document.querySelector('[role="dialog"]')?.textContent).toContain('OAuth 筛选与操作');
});
