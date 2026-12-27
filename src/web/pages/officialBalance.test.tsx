// @vitest-environment jsdom
import { MemoryRouter } from 'react-router-dom';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { ToastProvider } from '../components/Toast.js';
import Accounts from './Accounts.js';
import Settings from './Settings.js';

const api = vi.hoisted(() => ({
  addAccount: vi.fn(), getTask: vi.fn(),
  getAccountsSnapshot: vi.fn(), getAuthInfo: async () => ({}), getRuntimeSettings: async () => ({}),
  getRuntimeDatabaseConfig: async () => ({}), getBrandList: async () => ({}), getModelTokenCandidates: async () => ({}),
  updateRuntimeSettings: vi.fn().mockResolvedValue({ success: true }),
}));
vi.mock('../api.js', () => ({ api }));

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it.each([375, 1440])('原版 %i 宽度显示折算说明和原币金额，不虚构已用金额', async (width) => {
  vi.stubGlobal('innerWidth', width);
  const site = { id: 1, name: 'DeepSeek', platform: 'openai', url: 'https://api.deepseek.com', status: 'active' };
  api.getAccountsSnapshot.mockResolvedValue({ sites: [site], accounts: [{
    id: 1, siteId: 1, site, username: '测试', credentialMode: 'apikey', status: 'active',
    capabilities: { canRefreshBalance: true, canCheckin: false, proxyOnly: false },
    lastBalanceRefresh: '2026-01-01T00:00:00Z', balance: -1.5, balanceUsed: null,
    balanceConversion: { cny: 14, usd: -3.5, cnyPerUsd: 7 },
  }] });
  render(<MemoryRouter initialEntries={['/accounts?segment=apikey']}><ToastProvider><Accounts /></ToastProvider></MemoryRouter>);
  expect(await screen.findByText(/按设置汇率折算/)).toBeTruthy();
  expect(screen.getByText(/14 CNY/).textContent).toContain('− 3.5 USD');
  expect(screen.getByText(/-\$1\.50/)).toBeTruthy();
  expect(screen.queryByText('$0.00')).toBeNull();
  if (width === 375) fireEvent.click(screen.getByRole('button', { name: '详情' }));
  expect(screen.getByRole('button', { name: '刷新' })).toBeTruthy();
});

it('原版设置显示汇率默认值、校验范围并保存小数', async () => {
  render(<MemoryRouter><ToastProvider><Settings /></ToastProvider></MemoryRouter>);
  const field = await screen.findByLabelText<HTMLInputElement>('每 1 美元兑换人民币');
  expect(field.value).toBe('7');
  expect(screen.getByText(/下次刷新余额后生效/)).toBeTruthy();
  const save = screen.getByRole('button', { name: '保存定时任务' });
  fireEvent.change(field, { target: { value: '0' } });
  fireEvent.click(save);
  expect(api.updateRuntimeSettings).not.toHaveBeenCalled();
  fireEvent.change(field, { target: { value: '7.25' } });
  fireEvent.click(save);
  await waitFor(() => expect(api.updateRuntimeSettings).toHaveBeenCalledWith(expect.objectContaining({ balanceCnyPerUsd: 7.25 })));
});

it('原版添加官方 API Key 后显示后台任务的余额失败原因', async () => {
  const site = { id: 1, name: 'DeepSeek', platform: 'openai', url: 'https://api.deepseek.com', status: 'active' };
  const warning = '连接已保存，余额刷新失败（HTTP 401），请检查余额查询权限';
  api.getAccountsSnapshot.mockResolvedValue({ sites: [site], accounts: [] });
  api.addAccount.mockResolvedValue({ id: 2, queued: true, jobId: 'init-2', capabilities: { canRefreshBalance: true } });
  api.getTask.mockResolvedValue({ task: { status: 'succeeded', result: {
    refreshedBalance: false, coverageRefresh: { refresh: [], rebuild: null, balance: { success: false, error: warning } },
  } } });
  render(<MemoryRouter initialEntries={['/accounts?segment=apikey&siteId=1&create=1']}><ToastProvider><Accounts /></ToastProvider></MemoryRouter>);
  fireEvent.change(await screen.findByPlaceholderText('粘贴 API Key'), { target: { value: 'example-key' } });
  const skip = screen.getByRole<HTMLInputElement>('checkbox', { name: /跳过模型验证/ });
  if (!skip.checked) fireEvent.click(skip);
  fireEvent.click(screen.getByRole('button', { name: '添加连接' }));
  await screen.findByText(warning);
  expect(screen.queryByText(/模型或路由刷新未完成/)).toBeNull();
  expect(api.addAccount).toHaveBeenCalledOnce();
});
