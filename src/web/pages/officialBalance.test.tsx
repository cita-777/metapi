// @vitest-environment jsdom
import { MemoryRouter } from 'react-router-dom';
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { ToastProvider } from '../components/Toast.js';
import { persistAuthSession } from '../authSession.js';
import { deferred } from '../test-utils/deferred.js';
import Accounts from './Accounts.js';
import Settings from './Settings.js';

const api = vi.hoisted(() => ({
  addAccount: vi.fn(), getTask: vi.fn(), verifyToken: vi.fn(), batchUpdateAccounts: vi.fn(),
  getAccountsSnapshot: vi.fn(), getAuthInfo: async () => ({}), getRuntimeSettings: vi.fn().mockResolvedValue({}),
  getRuntimeDatabaseConfig: async () => ({}), getBrandList: async () => ({}), getModelTokenCandidates: async () => ({}),
  updateRuntimeSettings: vi.fn().mockResolvedValue({ success: true }),
}));
vi.mock('../api.js', async (importOriginal) => {
  const original = await importOriginal<typeof import('../api.js')>();
  return { api: { ...api, refreshBalance: original.api.refreshBalance } };
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  vi.unstubAllGlobals();
});

const vendor = { id: 1, name: 'DeepSeek', platform: 'openai', url: 'https://api.deepseek.com', status: 'active' };
const snapshot = (balance?: number) => ({ sites: [vendor], accounts: balance === undefined ? [] : [{
  id: 2, siteId: 1, site: vendor, username: '测试', credentialMode: 'apikey', status: 'active',
  capabilities: { canRefreshBalance: true, canCheckin: false, proxyOnly: false },
  lastBalanceRefresh: '2026-01-01T00:00:00Z', balance, balanceUsed: null,
}] });

function signIn() {
  const storage = new Map<string, string>();
  vi.stubGlobal('localStorage', {
    getItem: (key: string) => storage.get(key) ?? null,
    setItem: (key: string, value: string) => storage.set(key, value),
    removeItem: (key: string) => storage.delete(key),
  });
  persistAuthSession(undefined, 'example-session');
}

async function addKeys(...keys: string[]) {
  const view = render(<MemoryRouter initialEntries={['/accounts?segment=apikey&siteId=1&create=1']}><ToastProvider><Accounts /></ToastProvider></MemoryRouter>);
  fireEvent.change(await screen.findByPlaceholderText('粘贴 API Key'), { target: { value: keys.join('\n') } });
  const skip = screen.getByRole<HTMLInputElement>('checkbox', { name: /跳过模型验证/ });
  if (!skip.checked) fireEvent.click(skip);
  fireEvent.click(screen.getByRole('button', { name: keys.length > 1 ? '批量添加连接' : '添加连接' }));
  return view;
}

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

it('原版手动刷新收到 409 后提示重新刷新，不显示余额已刷新', async () => {
  signIn();
  const message = '连接或站点设置已变更，请重新刷新';
  const fetch = vi.fn().mockResolvedValueOnce(Response.json({ message }, { status: 409 }));
  vi.stubGlobal('fetch', fetch);
  api.getAccountsSnapshot.mockResolvedValue(snapshot(9));
  render(<MemoryRouter initialEntries={['/accounts?segment=apikey']}><ToastProvider><Accounts /></ToastProvider></MemoryRouter>);
  fireEvent.click(await screen.findByRole('button', { name: '刷新' }));
  expect(await screen.findByText(message)).toBeTruthy();
  expect(screen.queryByText('余额已刷新')).toBeNull();
  expect(fetch).toHaveBeenCalledWith('/api/accounts/2/balance', expect.objectContaining({ method: 'POST' }));
});

it('原版批量刷新后只保留跳过的连接供重试', async () => {
  const list = snapshot(9);
  list.accounts.push({ ...list.accounts[0]!, id: 3, username: '备用' });
  api.getAccountsSnapshot.mockResolvedValue(list);
  api.batchUpdateAccounts.mockResolvedValueOnce({
    success: true, successIds: [2], failedItems: [{ id: 3, message: '连接或站点设置已变更，请重新刷新' }],
  }).mockResolvedValueOnce({ success: true, successIds: [3], failedItems: [] });
  render(<MemoryRouter initialEntries={['/accounts?segment=apikey']}><ToastProvider><Accounts /></ToastProvider></MemoryRouter>);
  fireEvent.click(within(await screen.findByRole('row', { name: /连接名称/ })).getByRole('checkbox'));
  const refresh = () => fireEvent.click(screen.getByRole('button', { name: '批量刷新余额' }));
  refresh();
  await screen.findByText('批量操作完成：成功 1，失败 1');
  expect(screen.getByText('已选 1 项')).toBeTruthy();
  refresh();
  await screen.findByText('批量操作完成：成功 1');
  expect(api.batchUpdateAccounts).toHaveBeenLastCalledWith({ ids: [3], action: 'refreshBalance' });
});

it.each([7.25, 0])('原版保存其他定时设置时不校验、不回写未修改的汇率 %s', async (balanceCnyPerUsd) => {
  api.getRuntimeSettings.mockResolvedValueOnce({ balanceCnyPerUsd });
  render(<MemoryRouter><ToastProvider><Settings /></ToastProvider></MemoryRouter>);
  const field = await screen.findByLabelText<HTMLInputElement>('每 1 美元兑换人民币');
  expect(field.value).toBe(String(balanceCnyPerUsd));
  fireEvent.change(screen.getByDisplayValue('0 * * * *'), { target: { value: '15 * * * *' } });
  fireEvent.click(screen.getByRole('button', { name: '保存定时任务' }));
  await screen.findByText('定时任务设置已保存');
  expect(api.updateRuntimeSettings.mock.calls[0]?.[0]).toMatchObject({ balanceRefreshCron: '15 * * * *' });
  expect(api.updateRuntimeSettings.mock.calls[0]?.[0]).not.toHaveProperty('balanceCnyPerUsd');
});

it('原版设置显示汇率默认值、校验范围并保存小数，改回当前基准后不再提交', async () => {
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
  await screen.findByText('定时任务设置已保存');
  expect(api.updateRuntimeSettings).toHaveBeenCalledWith(expect.objectContaining({ balanceCnyPerUsd: 7.25 }));
  fireEvent.change(field, { target: { value: '8' } });
  fireEvent.change(field, { target: { value: '7.25' } });
  await act(async () => { fireEvent.click(save); });
  expect(api.updateRuntimeSettings.mock.calls[1]?.[0]).not.toHaveProperty('balanceCnyPerUsd');
});

it('原版汇率保存失败可重试，成功后只以实际提交值为基准', async () => {
  api.getRuntimeSettings.mockResolvedValueOnce({ balanceCnyPerUsd: 8 });
  const pending = deferred<{ success: boolean }>();
  api.updateRuntimeSettings.mockResolvedValueOnce({ success: false, message: '设置保存失败' }).mockReturnValueOnce(pending.promise);
  render(<MemoryRouter><ToastProvider><Settings /></ToastProvider></MemoryRouter>);
  const field = await screen.findByLabelText<HTMLInputElement>('每 1 美元兑换人民币');
  const save = screen.getByRole('button', { name: '保存定时任务' });
  fireEvent.change(field, { target: { value: '7.5' } });
  fireEvent.click(save);
  await screen.findByText('设置保存失败');
  fireEvent.click(save);
  fireEvent.change(field, { target: { value: '8' } });
  await act(async () => { pending.resolve({ success: true }); });
  await act(async () => { fireEvent.click(save); });
  await act(async () => { fireEvent.click(save); });
  expect(api.updateRuntimeSettings.mock.calls.map(([body]) => body.balanceCnyPerUsd)).toEqual([7.5, 7.5, 8, undefined]);
  expect(api.updateRuntimeSettings.mock.calls[3]?.[0]).not.toHaveProperty('balanceCnyPerUsd');
});

it('原版单个添加不支持余额的普通 Key 时只显示排队提示，不读取初始化任务', async () => {
  api.getAccountsSnapshot.mockResolvedValue(snapshot());
  api.addAccount.mockResolvedValue({
    id: 2, queued: true, jobId: 'init-2', capabilities: { canRefreshBalance: false }, message: '正在发现模型',
  });
  await addKeys('example-key');
  await screen.findByText('正在发现模型');
  expect(api.getTask).not.toHaveBeenCalled();
});

it('原版添加官方 API Key 后显示后台任务的余额失败原因', async () => {
  const warning = '连接已保存，余额刷新失败（HTTP 401），请检查余额查询权限';
  api.getAccountsSnapshot.mockResolvedValue(snapshot());
  api.addAccount.mockResolvedValue({ id: 2, queued: true, jobId: 'init-2', capabilities: { canRefreshBalance: true } });
  api.getTask.mockResolvedValue({ task: { status: 'succeeded', result: {
    refreshedBalance: false, coverageRefresh: { refresh: [], rebuild: null, balance: { success: false, error: warning } },
  } } });
  await addKeys('example-key');
  await screen.findByText(warning);
  expect(screen.queryByText(/模型或路由刷新未完成/)).toBeNull();
  expect(api.addAccount).toHaveBeenCalledOnce();
});

it.each(['success', 'error'])('原版任务完成后的余额不受较早列表请求的迟到结果影响（%s）', async (response) => {
  const older = deferred<ReturnType<typeof snapshot>>();
  api.getAccountsSnapshot.mockResolvedValueOnce(snapshot()).mockReturnValueOnce(older.promise).mockResolvedValue(snapshot(12.5));
  api.addAccount.mockResolvedValue({ id: 2, queued: true, jobId: 'init-2', capabilities: { canRefreshBalance: true } });
  api.getTask.mockResolvedValue({ task: { status: 'succeeded', result: { refreshedBalance: true } } });
  await addKeys('example-key');
  await screen.findByText('$12.50');
  await act(async () => {
    if (response === 'success') older.resolve(snapshot(1.25));
    else older.reject(new Error('旧请求失败'));
  });
  expect(screen.queryByText('旧请求失败')).toBeNull();
  expect(screen.getByText('$12.50')).toBeTruthy();
  expect(screen.queryByText('$1.25')).toBeNull();
});

it('原版会话首次余额失败后重新读取任务更新的凭据状态', async () => {
  const site = { id: 1, name: '面板', platform: 'new-api', status: 'active' };
  const session = { id: 2, siteId: 1, site, username: '测试账号', credentialMode: 'session', status: 'active' };
  const pending = deferred<unknown>();
  api.getAccountsSnapshot.mockResolvedValueOnce({ sites: [site], accounts: [] })
    .mockResolvedValueOnce({ sites: [site], accounts: [session] })
    .mockResolvedValue({ sites: [site], accounts: [{ ...session, status: 'expired' }] });
  api.verifyToken.mockResolvedValue({ success: true, tokenType: 'session' });
  api.addAccount.mockResolvedValue({ id: 2, queued: true, jobId: 'init-2', capabilities: { canRefreshBalance: true } });
  api.getTask.mockReturnValue(pending.promise);
  render(<MemoryRouter initialEntries={['/accounts?siteId=1&create=1']}><ToastProvider><Accounts /></ToastProvider></MemoryRouter>);
  fireEvent.change(await screen.findByPlaceholderText(/粘贴 Session Access Token/), { target: { value: 'example-session' } });
  fireEvent.click(screen.getByRole('button', { name: '验证 Token' }));
  await screen.findByText(/Session 验证成功/);
  fireEvent.click(screen.getByRole('button', { name: '添加连接' }));
  await screen.findByText('测试账号');
  pending.resolve({ task: { status: 'succeeded', result: { coverageRefresh: {
    balance: { success: false, error: '连接已保存，余额刷新失败（HTTP 401），请检查余额查询权限' },
  } } } });
  await screen.findByText(/余额刷新失败.*HTTP 401/);
  expect(await screen.findByText('已过期')).toBeTruthy();
});

const batch = {
  batch: true, createdCount: 3, failedCount: 1,
  items: [
    { status: 'created', id: 2, username: '甲', jobId: 'first' },
    { status: 'created', id: 3, username: '乙', jobId: 'second' },
    { status: 'created', id: 4, username: '丙', jobId: 'third' },
    { status: 'failed', index: 3, message: '没有通过校验' },
  ],
};

it('原版批量添加保留创建失败提示，已保存的连接合并提示余额失败并更新成功余额', async () => {
  api.getAccountsSnapshot.mockResolvedValueOnce(snapshot()).mockResolvedValueOnce(snapshot()).mockResolvedValue(snapshot(12.5));
  api.addAccount.mockResolvedValue(batch);
  api.getTask.mockImplementation(async (id: string) => ({ task: { status: 'succeeded', result: id === 'first'
    ? { refreshedBalance: true }
    : { coverageRefresh: { balance: { success: false, error: `连接已保存，余额刷新失败（HTTP ${id === 'second' ? 401 : 429}）` } } },
  } }));
  await addKeys('example-a', 'example-b', 'example-c', 'example-d');
  await screen.findByText(/没有通过校验/);
  await screen.findByText(/2 个连接余额刷新失败.*乙.*HTTP 401.*丙.*HTTP 429/);
  expect(await screen.findByText('$12.50')).toBeTruthy();
  expect(api.getTask).toHaveBeenCalledTimes(3);
  expect(api.addAccount).toHaveBeenCalledOnce();
});

it('原版批量提示列出两项余额失败后，只再列一项任务读取失败', async () => {
  api.getAccountsSnapshot.mockResolvedValue(snapshot());
  api.addAccount.mockResolvedValue({ batch: true, createdCount: 4, items: ['甲', '乙', '丙', '丁'].map((username, id) => ({
    status: 'created', id: id + 1, username, jobId: username,
  })) });
  api.getTask.mockImplementation(async (id: string) => {
    if (id === '甲' || id === '丁') throw new Error('example-private-body');
    return { task: { status: 'succeeded', result: { coverageRefresh: {
      balance: { success: false, error: '连接已保存，余额刷新失败（HTTP 429）' },
    } } } };
  });
  await addKeys('example-a', 'example-b', 'example-c', 'example-d');
  const warning = await screen.findByText(/2 个连接余额刷新失败.*乙.*丙.*2 个连接的初始化需要检查.*甲.*暂时无法确认/);
  expect(warning.textContent).toMatch(/…$/);
  expect(warning.textContent).not.toMatch(/丁|example-private-body/);
});

it.each(['卸载', '切换会话'])('原版批量等待在%s时取消，迟到结果不刷新列表', async (action) => {
  const pending = deferred<unknown>();
  signIn();
  api.getAccountsSnapshot.mockResolvedValue(snapshot());
  api.addAccount.mockResolvedValue(batch);
  api.getTask.mockReturnValue(pending.promise);
  const view = await addKeys('example-a', 'example-b', 'example-c', 'example-d');
  await screen.findByText(/没有通过校验/);
  expect(api.getTask).toHaveBeenCalled();
  if (action === '卸载') view.unmount();
  else persistAuthSession(undefined, 'example-new-session');
  expect(api.getTask.mock.calls.every(([, options]) => options.signal.aborted)).toBe(true);
  await act(async () => pending.resolve({ task: { status: 'succeeded', result: { refreshedBalance: true } } }));
  expect(api.getAccountsSnapshot).toHaveBeenCalledTimes(2);
});
