// @vitest-environment jsdom
import { MemoryRouter } from 'react-router-dom';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { ToastProvider } from '../components/Toast.js';
import Accounts from './Accounts.js';
import { TokensPanel } from './tokens/TokensPanel.js';

const { addAccount, addAccountToken, getAccountsSnapshot } = vi.hoisted(() => ({
  addAccount: vi.fn(),
  addAccountToken: vi.fn(),
  getAccountsSnapshot: vi.fn(),
}));
const gateway = { id: 1, name: 'OpenRouter', platform: 'openrouter', status: 'active' };
const connection = { id: 1, siteId: 1, site: gateway, credentialMode: 'session', username: '甲', status: 'active', hasModelKey: false };
vi.mock('../api.js', () => ({
  api: {
    getAccountsSnapshot,
    getAccountTokens: async () => [],
    addAccountToken,
    verifyToken: async () => ({ success: true, tokenType: 'session' }),
    addAccount,
  },
}));

afterEach(() => {
  cleanup();
  vi.resetAllMocks();
  vi.unstubAllGlobals();
});

it('旧版添加 API Key 可以改用管理 Key，在确认创建之前显示 USD 限额和说明', async () => {
  addAccount.mockResolvedValue({ id: 1, success: true });
  getAccountsSnapshot.mockResolvedValue({ accounts: [], sites: [gateway, { ...gateway, id: 2, name: '面板', platform: 'new-api' }] });
  render(
    <MemoryRouter initialEntries={['/accounts?segment=apikey&siteId=1&create=1']}>
      <ToastProvider><Accounts /></ToastProvider>
    </MemoryRouter>,
  );
  fireEvent.click(await screen.findByRole('button', { name: '改用管理 Key' }));
  fireEvent.click(await screen.findByRole('combobox', { name: /OpenRouter/ }));
  fireEvent.click(await screen.findByRole('option', { name: /^面板/ }));
  expect(screen.getByRole('button', { name: '账号密码登录' })).toBeTruthy();
  fireEvent.click(screen.getByRole('combobox', { name: /面板/ }));
  fireEvent.click(await screen.findByRole('option', { name: /^OpenRouter/ }));
  const field = await screen.findByLabelText('管理 Key');
  expect(screen.queryByRole('button', { name: '账号密码登录' })).toBeNull();
  expect(screen.getByText('保存后会在你的 OpenRouter 账号中新建一个模型 Key')).toBeTruthy();
  fireEvent.change(field, { target: { value: 'sk-or-v1-example-management' } });
  fireEvent.change(screen.getByLabelText('消费限额（USD）'), { target: { value: '0.35' } });
  fireEvent.click(screen.getByRole('button', { name: '验证管理 Key' }));
  const submit = screen.getByRole<HTMLButtonElement>('button', { name: '添加连接' });
  await waitFor(() => expect(submit.disabled).toBe(false));
  fireEvent.click(submit);
  await waitFor(() => expect(addAccount).toHaveBeenCalledTimes(1));
  const [body] = addAccount.mock.calls[0]!;
  expect(body.autoCreateModelKey).toBe(true);
  expect(body.limitUsd).toBe(0.35);
  expect(body.creationId).toBeTruthy();
});

it.each([375, 1320])('旧版 %i 宽度下只给令牌页可选的连接显示新建或粘贴', async (width) => {
  vi.stubGlobal('innerWidth', width);
  getAccountsSnapshot.mockResolvedValue({ sites: [gateway], accounts: [
    connection,
    { ...connection, id: 2, username: '乙', status: 'disabled' },
    { ...connection, id: 3, username: '丙', status: 'expired' },
    { ...connection, id: 4, username: '丁', site: { ...gateway, status: 'disabled' } },
  ] });
  render(<MemoryRouter initialEntries={['/accounts']}><ToastProvider><Accounts /></ToastProvider></MemoryRouter>);
  await screen.findByText('丙');
  expect(screen.getAllByRole('button', { name: '新建或粘贴' })).toHaveLength(1);
});

it('旧版添加管理连接时重选站点、切走再切回都复用对应创建 ID', async () => {
  getAccountsSnapshot.mockResolvedValue({ accounts: [], sites: [gateway, { ...gateway, id: 2, name: '备用' }] });
  addAccount.mockRejectedValue(new Error('可能已创建，请先到 OpenRouter 核对，勿重复提交'));
  render(<MemoryRouter initialEntries={['/accounts?siteId=1&create=1']}><ToastProvider><Accounts /></ToastProvider></MemoryRouter>);
  const submit = async () => {
    fireEvent.change(await screen.findByLabelText('管理 Key'), { target: { value: 'sk-or-v1-example-management' } });
    fireEvent.click(screen.getByRole('button', { name: '验证管理 Key' }));
    const button = screen.getByRole<HTMLButtonElement>('button', { name: '添加连接' });
    await waitFor(() => expect(button.disabled).toBe(false));
    const count = addAccount.mock.calls.length;
    fireEvent.click(button);
    await waitFor(() => expect(addAccount).toHaveBeenCalledTimes(count + 1));
    return addAccount.mock.calls.at(-1)![0].creationId;
  };
  const select = async (name: RegExp) => {
    fireEvent.click(screen.getByRole('combobox', { name: /\(openrouter\)/ }));
    fireEvent.click(await screen.findByRole('option', { name }));
  };
  const first = await submit();
  await select(/^OpenRouter/);
  expect(await submit()).toBe(first);
  await select(/^备用/);
  expect(await submit()).not.toBe(first);
  await select(/^OpenRouter/);
  expect(await submit()).toBe(first);
});

it('旧版令牌页切走再切回同一连接时复用创建 ID，关闭后重新生成', async () => {
  getAccountsSnapshot.mockResolvedValue({ sites: [gateway], accounts: [connection, { ...connection, id: 2, username: '乙' }] });
  addAccountToken.mockRejectedValue(new Error('可能已创建，请先到 OpenRouter 核对，勿重复提交'));
  render(<MemoryRouter initialEntries={['/accounts?segment=tokens&accountId=1&create=1']}><ToastProvider><TokensPanel /></ToastProvider></MemoryRouter>);
  const submit = async () => {
    const count = addAccountToken.mock.calls.length;
    fireEvent.click(await screen.findByRole('button', { name: '保存模型 Key' }));
    await waitFor(() => expect(addAccountToken).toHaveBeenCalledTimes(count + 1));
    return addAccountToken.mock.calls.at(-1)![0].creationId;
  };
  const select = async (name: RegExp) => {
    const dialog = within(screen.getByRole('dialog'));
    fireEvent.click(dialog.getByRole('combobox'));
    fireEvent.click(await dialog.findByRole('option', { name }));
  };
  const first = await submit();
  await select(/^乙/);
  expect(await submit()).not.toBe(first);
  await select(/^甲/);
  expect(await submit()).toBe(first);
  fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: '取消' }));
  fireEvent.click(screen.getByRole('button', { name: '+ 新增令牌' }));
  expect(await submit()).not.toBe(first);
});
