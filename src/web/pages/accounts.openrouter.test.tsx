// @vitest-environment jsdom
import { MemoryRouter } from 'react-router-dom';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { ToastProvider } from '../components/Toast.js';
import Accounts from './Accounts.js';

const { addAccount } = vi.hoisted(() => ({ addAccount: vi.fn().mockResolvedValue({ id: 1, success: true }) }));
vi.mock('../api.js', () => ({
  api: {
    getAccountsSnapshot: async () => ({
      accounts: [], sites: [{ id: 1, name: 'OpenRouter', platform: 'openrouter', status: 'active' }],
    }),
    verifyToken: async () => ({ success: true, tokenType: 'session' }),
    addAccount,
  },
}));

afterEach(cleanup);

it('旧版添加 API Key 可以改用管理 Key，在确认创建之前显示 USD 限额和说明', async () => {
  render(
    <MemoryRouter initialEntries={['/accounts?segment=apikey&siteId=1&create=1']}>
      <ToastProvider><Accounts /></ToastProvider>
    </MemoryRouter>,
  );
  fireEvent.click(await screen.findByRole('button', { name: '改用管理 Key' }));
  const field = await screen.findByLabelText('管理 Key');
  expect(screen.queryByRole('button', { name: '账号密码' })).toBeNull();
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
