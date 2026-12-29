// @vitest-environment jsdom
import { act, fireEvent, screen, waitFor } from '@testing-library/react';
import { beforeEach, expect, it } from 'vitest';
import { renderPage, reply, server, setupPageTests } from '@/testing/page';
import {
  clearAuthSession,
  getAuthToken,
  persistAuthSession,
} from '../../../authSession';
import { AuthScreen } from './AuthScreen';
import { useAdminSession } from './useAdminSession';

setupPageTests();

const INFO = 'GET /api/trpc/credentials.info';

function App() {
  const auth = useAdminSession();
  if (auth.status !== 'authenticated') return <AuthScreen auth={auth} />;
  return (
    <button type="button" onClick={auth.logout}>
      退出登录
    </button>
  );
}

const token = () => screen.findByLabelText('管理员令牌');
const enter = async (value: string) =>
  fireEvent.change(await token(), { target: { value } });

beforeEach(() => {
  clearAuthSession();
  server.on({ [INFO]: { masked: 'demo****oken' } });
});

it('填了令牌才能登录，按回车也可以', async () => {
  renderPage(<App />);
  expect(await screen.findByRole('button', { name: '登录' })).toHaveProperty('disabled', true);
  await enter('  demo-token ');
  fireEvent.submit((await token()).closest('form')!);
  expect(await screen.findByRole('button', { name: '退出登录' })).toBeTruthy();
  expect(getAuthToken()).toBe('demo-token');
});

it.each([
  ['令牌不对', 401, 'Invalid token', '登录令牌无效'],
  ['IP 不在白名单', 403, 'IP not allowed', '当前 IP 不在管理白名单中'],
  ['试得太多', 429, 'Too many authentication attempts', '尝试次数太多，请稍后再试'],
  ['服务出错', 500, 'internal error', '服务端异常，请稍后重试'],
])('%s时说明原因，不保存令牌；改动后收起原因', async (_, status, error, text) => {
  server.on({ [INFO]: reply(status, { error }) });
  renderPage(<App />);
  await enter('demo-token');
  fireEvent.click(screen.getByRole('button', { name: '登录' }));
  expect((await screen.findByRole('alert')).textContent).toBe(text);
  expect(await token()).toHaveProperty('value', 'demo-token');
  expect(getAuthToken()).toBeNull();
  await enter('demo-token-2');
  expect(screen.queryByRole('alert')).toBeNull();
});

it('用着的时候登录失效，回到登录页并说明原因', async () => {
  persistAuthSession(undefined, 'demo-token');
  renderPage(<App />);
  await screen.findByRole('button', { name: '退出登录' });
  act(() => clearAuthSession());
  expect((await screen.findByRole('alert')).textContent).toBe('登录已失效，请重新登录');
});

it('自己退出登录时不提示失效', async () => {
  persistAuthSession(undefined, 'demo-token');
  renderPage(<App />);
  fireEvent.click(await screen.findByRole('button', { name: '退出登录' }));
  expect(await token()).toBeTruthy();
  expect(screen.queryByRole('alert')).toBeNull();
});

it('打开页面时连不上服务器，可以重试，也可以换一个令牌', async () => {
  persistAuthSession(undefined, 'demo-token');
  server.on({ [INFO]: reply(503, { message: '服务正在启动' }) });
  renderPage(<App />);
  expect((await screen.findByRole('alert')).textContent).toBe('服务端异常，请稍后重试');
  expect(screen.getByRole('button', { name: '使用其他令牌登录' })).toBeTruthy();
  server.on({ [INFO]: { masked: 'demo****oken' } });
  fireEvent.click(screen.getByRole('button', { name: '重试' }));
  expect(await screen.findByRole('button', { name: '退出登录' })).toBeTruthy();
  expect(server.requests(INFO)).toHaveLength(2);
});

it('可以切换语言', async () => {
  renderPage(<App />);
  fireEvent.click(await screen.findByRole('button', { name: 'Switch to English' }));
  await waitFor(() => expect(document.documentElement.lang).toBe('en'));
  expect(screen.queryByRole('button', { name: 'Switch to English' })).toBeNull();
});
