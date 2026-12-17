// @vitest-environment jsdom
import { readFileSync } from 'node:fs';
import { createElement } from 'react';
import { expect, it, vi } from 'vitest';
import { buttonByText, installStylesheet, renderPage } from '../test-utils/renderer.js';
import Accounts from './Accounts.js';
import { TokensPanel } from './tokens/TokensPanel.js';

const stylesheet = readFileSync('src/web/index.css', 'utf8');

vi.mock('../api.js', () => ({
  api: {
    getAccountsSnapshot: async () => ({ accounts: [], sites: [] }),
    getAccountTokens: async () => [{ id: 8, accountId: 1, name: '布局测试令牌', enabled: true }],
  },
}));

it('连接管理中的令牌工具栏靠右换行，表格行操作也可换行', async () => {
  installStylesheet(stylesheet);
  const page = await renderPage(createElement(Accounts), '/accounts?segment=tokens');
  const header = page.querySelector('.page-header')!;
  const actions = buttonByText(header, '+ 新增令牌').parentElement!;
  expect(getComputedStyle(actions).justifyContent).toBe('flex-end');
  expect(getComputedStyle(actions).flexWrap).toBe('wrap');

  const row = page.querySelector('table tbody tr')!;
  expect(row.textContent).toContain('布局测试令牌');
  const edit = buttonByText(row, '编辑');
  expect(getComputedStyle(edit.closest('td')!).whiteSpace).toBe('normal');
  expect(getComputedStyle(edit.parentElement!).display).toBe('flex');
  expect(getComputedStyle(edit.parentElement!).flexWrap).toBe('wrap');
});

it('独立令牌页将操作放在自己的标题下，使用默认对齐', async () => {
  installStylesheet(stylesheet);
  const page = await renderPage(createElement(TokensPanel));
  const header = page.querySelector('.page-header')!;
  expect(header.querySelector('h2')?.textContent).toBe('账号令牌');
  const actions = buttonByText(header, '+ 新增令牌').parentElement!;
  expect(getComputedStyle(actions).justifyContent).not.toBe('flex-end');
});
