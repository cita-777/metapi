// @vitest-environment jsdom
import { subscribedId, taskReply } from '../../../../test-utils/taskEvents';
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { expect, it } from 'vitest';
import { renderPage, server, setupPageTests } from '@/testing/page';
import { account, site } from '@/testing/records';
import { deferred } from '../../../../test-utils/deferred';
import SitesPage from '../SitesPage';
import './ConnectionEditor';

setupPageTests();

async function submitBatch() {
  const pending = deferred<unknown>();
  const vendor = site({ name: 'DeepSeek', platform: 'openai', url: 'https://api.deepseek.com', connectionModes: ['apikey'] });
  server.on({
    'GET /api/trpc/accounts.balanceConversions': [],
    'GET /api/sites': [vendor], 'GET /api/accounts': { accounts: [] },
    'POST /api/accounts': ({ body }: { body: { accessToken: string } }) => {
      const accountId = body.accessToken === 'example-a' ? 2 : 3;
      return { accountId, status: 'active', identityRevision: 1, initialization: { status: 'queued', taskId: 'init-' + accountId, reused: false } };
    },
    'POST /api/trpc/accounts.addModels': ({ body }: { body: { id: number } }) => ({ id: body.id }),
    'GET /api/trpc/tasks.watch': (request: { query: URLSearchParams }) => subscribedId(request) === 'init-2'
      ? pending.promise : taskReply('init-3', { result: { refreshedBalance: true } }),
  });
  renderPage(<SitesPage />, { path: '/sites?connect=1' });
  const name = /^(添加连接|Add connection)$/;
  const dialog = within(await screen.findByRole('dialog', { name }));
  fireEvent.change(dialog.getByLabelText(/^API Key/), { target: { value: 'example-a\nexample-b' } });
  fireEvent.click(dialog.getByRole('button', { name }));
  await screen.findByText(/连接已保存.*可以先关闭|Connections saved.*can close/);
  return { pending, vendor, dialog };
}

it.each(['zh', 'en'])('新版批量添加保留余额成功的连接，合并提示失败的连接名和原因（%s）', async (language) => {
  localStorage.setItem('app_language', language);
  const { pending, vendor } = await submitBatch();
  server.on({ 'GET /api/accounts': { accounts: [account({ id: 3, site: vendor, displayName: 'DeepSeek #2', balance: 12.5 })] } });
  pending.resolve(taskReply('init-2', { result: { coverageRefresh: {
    balance: { success: false, error: '连接已保存，余额刷新失败（HTTP 429），请稍后再试' },
  } } }));
  await screen.findByText(language === 'zh'
    ? /1 个连接余额刷新失败.*DeepSeek #1.*HTTP 429/
    : /Balance refresh failed for 1 connection:.*DeepSeek #1.*HTTP 429.*Try again later/);
  expect(await screen.findByTitle('$12.5')).toBeTruthy();
  expect(screen.queryByText(/批量添加完成|Batch add completed/)).toBeNull();
  expect(server.requests('POST /api/accounts')).toHaveLength(2);
  expect(server.requests('GET /api/trpc/tasks.watch').map(subscribedId).sort()).toEqual(['init-2', 'init-3']);
  await waitFor(() => expect(screen.queryByRole('dialog', { name: /^(添加连接|Add connection)$/ })).toBeNull());
});

it('新版批量等待时可以直接关闭，迟到结果不再提示或刷新', async () => {
  const { pending, dialog } = await submitBatch();
  fireEvent.click(dialog.getByRole('button', { name: '关闭添加连接' }));
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  expect(screen.queryByRole('alertdialog')).toBeNull();
  const reads = server.requests('GET /api/accounts').length;
  await act(async () => pending.resolve(taskReply('init-2', { result: { refreshedBalance: true } })));
  expect(server.requests('GET /api/accounts')).toHaveLength(reads);
  expect(screen.queryByText(/批量添加完成/)).toBeNull();
});

it('新版余额初始化失败时说明连接已保存，模型成功不提示重新发现', async () => {
  const warning = '连接已保存，余额刷新失败（HTTP 429），请稍后再试';
  const vendor = site({ name: 'DeepSeek', platform: 'openai', url: 'https://api.deepseek.com', connectionModes: ['apikey'] });
  server.on({
    'GET /api/trpc/accounts.balanceConversions': [],
    'GET /api/sites': [vendor], 'GET /api/accounts': { accounts: [] },
    'POST /api/accounts': { accountId: 2, status: 'active', identityRevision: 1, initialization: { status: 'queued', taskId: 'init-2', reused: false } },
    'POST /api/trpc/accounts.addModels': { id: 2 },
    'GET /api/trpc/tasks.watch': taskReply('init-2', { result: {
      refreshedModels: true, rebuiltRoutes: true, refreshedBalance: false,
      coverageRefresh: { refresh: [{ accountId: 2, status: 'success', modelCount: 1 }], rebuild: null, balance: { success: false, error: warning } },
    } }),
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
    'GET /api/trpc/accounts.balanceConversions': [{ id: 1, identityRevision: 1, conversion: { cny: -10.5, cnyPerUsd: 7 } }],
    'GET /api/sites': [vendor],
    'GET /api/accounts': { accounts: [account({
      site: vendor, displayName: '测试连接', balance: -1.5, id: 1, identityRevision: 1,
      capabilities: { canRefreshBalance: true, canCheckin: false, proxyOnly: false },
    })] },
  });
  renderPage(<SitesPage />, { path: '/sites', width });
  expect(await screen.findByText(/按设置汇率折算/)).toBeTruthy();
  expect(screen.getByText(/-10.5 CNY/).textContent).toContain('7');
  expect(screen.getByTitle('-$1.5').textContent).toBe('-$1.50');
  expect(screen.queryByText(/累计消费/)).toBeNull();
});
