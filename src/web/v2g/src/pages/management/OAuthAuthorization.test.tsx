// @vitest-environment jsdom
import { useState } from 'react';
import { act, fireEvent, screen, waitFor } from '@testing-library/react';
import { beforeEach, expect, it, vi } from 'vitest';
import { oauthSessionNotFoundMessage } from '../../../../../shared/oauthRecovery.js';
import { deferred } from '../../../../test-utils/deferred';
import { renderPage, setupPageTests } from '@/testing/page';
import { api, type OAuthSessionInfo } from '../../../../api';
import { clearAuthSession } from '../../../../authSession';
import { OAuthAuthorization } from './OAuthAuthorization';

setupPageTests();
const start = () => ({
  sessionId: crypto.randomUUID(), provider: 'codex', authorizationUrl: 'https://provider.example.test/authorize',
  instructions: { redirectUri: 'http://localhost:1455/callback', callbackPort: 1455, callbackPath: '/callback', manualCallbackDelayMs: 0 },
});
const now = new Date().toISOString();
const metadata = { provider: 'codex', revision: 2, createdAt: now, updatedAt: now, expiresAt: now };
const success = (sessionId: string, identityRevision = 4): OAuthSessionInfo =>
  ({ ...metadata, status: 'success', accountId: 7, siteId: 3, identityRevision, sessionId });
const press = (name: string) => fireEvent.click(screen.getByRole('button', { name }));
const props = { provider: 'codex', projectId: '', proxyUrl: '' };

beforeEach(() => {
  vi.spyOn(api, 'startOAuthSession').mockImplementation(async () => start());
  vi.spyOn(api, 'startOAuthRebind').mockImplementation(async () => start());
});

it('重新授权中止上次等待，忽略上一会话迟到的结果，保留本次提交的身份代次', async () => {
  const first = deferred<OAuthSessionInfo>();
  const second = deferred<OAuthSessionInfo>();
  const watch = vi.spyOn(api, 'watchOAuthSession').mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
  const authorized = vi.fn();
  renderPage(<OAuthAuthorization {...props} rebindAccountId={7} expectedIdentityRevision={2} onAuthorized={authorized} />);
  press('开始 OAuth 授权');
  await screen.findByText('等待授权完成…');
  press('重新开始授权');
  await waitFor(() => expect(watch).toHaveBeenCalledTimes(2));
  expect(watch.mock.calls[0]![1]?.signal?.aborted).toBe(true);
  expect(api.startOAuthRebind).toHaveBeenCalledWith(7, expect.objectContaining({ expectedIdentityRevision: 2 }), expect.anything());
  await act(async () => first.resolve(success(watch.mock.calls[0]![0], 3)));
  expect(authorized).not.toHaveBeenCalled();
  await act(async () => second.resolve(success(watch.mock.calls[1]![0])));
  expect(authorized).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ identityRevision: 4 }));
  expect(screen.getByText('授权已完成。')).toBeTruthy();
});

it('自动通知和回填同时完成时只交付一次结果并清除回调输入', async () => {
  const pending = deferred<OAuthSessionInfo>();
  const watch = vi.spyOn(api, 'watchOAuthSession').mockReturnValue(pending.promise);
  vi.spyOn(api, 'submitOAuthCallback').mockImplementation(async id => success(id));
  const authorized = vi.fn();
  renderPage(<OAuthAuthorization {...props} onAuthorized={authorized} />);
  press('开始 OAuth 授权');
  await screen.findByText('等待授权完成…');
  press('没有自动完成？');
  fireEvent.change(screen.getByRole('textbox'), { target: { value: 'http://localhost/callback?code=fixture' } });
  press('提交地址');
  await screen.findByText('授权已完成。');
  await act(async () => pending.resolve(success(watch.mock.calls[0]![0])));
  expect(authorized).toHaveBeenCalledOnce();
  expect(screen.queryByRole('textbox')).toBeNull();
  expect(api.submitOAuthCallback).toHaveBeenCalledOnce();
});

it.each([true, false])('未完成授权只展示已核实的恢复指引，不写入连接（新建 %s）', async created => {
  const authorized = vi.fn();
  vi.spyOn(api, 'watchOAuthSession').mockImplementation(async sessionId => ({
    ...metadata, sessionId, status: 'error', code: 'authorization_failed',
    recovery: { accountId: 7, identityRevision: 4, created, sessionInvalid: true },
  }));
  renderPage(<OAuthAuthorization {...props} onAuthorized={authorized} />);
  press('开始 OAuth 授权');
  const alert = await screen.findByRole('alert');
  expect(alert.textContent).toContain('OAuth 会话已失效。OAuth 授权未完成，连接 #7');
  expect(alert.textContent).toMatch(created
    ? /刷新.*连接列表.*核对当前账号和工作区.*身份匹配且连接仍停用.*编辑页启用.*重新读取/
    : /原有设置和模型已恢复.*刷新.*核对当前账号、工作区和启停状态/);
  expect(authorized).not.toHaveBeenCalled();
  expect(screen.queryByText('打开授权页面')).toBeNull();
});

it('管理员退出后不向新会话交付结果', async () => {
  const pending = deferred<OAuthSessionInfo>();
  const watch = vi.spyOn(api, 'watchOAuthSession').mockReturnValue(pending.promise);
  const authorized = vi.fn();
  renderPage(<OAuthAuthorization {...props} onAuthorized={authorized} />);
  press('开始 OAuth 授权');
  await screen.findByText('等待授权完成…');
  await act(async () => {
    clearAuthSession();
    pending.resolve(success(watch.mock.calls[0]![0]));
  });
  expect(watch.mock.calls[0]![1]?.signal?.aborted).toBe(true);
  expect(authorized).not.toHaveBeenCalled();
  expect(screen.queryByText('打开授权页面')).toBeNull();
});

it('待确认的授权保留订阅，重复通知只交付一次，过期后撤销待确认结果', async () => {
  const pending = deferred<OAuthSessionInfo>();
  const watch = vi.spyOn(api, 'watchOAuthSession').mockReturnValue(pending.promise);
  vi.spyOn(api, 'prepareOAuthIdentity').mockResolvedValue(start());
  const authorized = vi.fn();
  const reset = vi.fn();
  renderPage(<OAuthAuthorization {...props} identityChange={{ accountId: 7, siteId: 3, expectedRevision: 1 }}
    onAuthorized={authorized} onReset={reset} />);
  press('开始 OAuth 授权');
  await screen.findByText('等待授权完成…');
  const [sessionId, options] = watch.mock.calls[0]!;
  reset.mockClear();
  act(() => {
    options!.onPrepared!({ ...metadata, sessionId, status: 'prepared' });
    options!.onPrepared!({ ...metadata, sessionId, status: 'prepared' });
  });
  expect(authorized).toHaveBeenCalledExactlyOnceWith({ sessionId, accountId: 7, prepared: true });
  expect(options?.signal?.aborted).toBe(false);
  expect(screen.getByText('授权已完成，保存后更换为新的授权')).toBeTruthy();
  await act(async () => pending.reject(new Error(oauthSessionNotFoundMessage)));
  expect(reset).toHaveBeenCalledOnce();
  expect(screen.queryByText('授权已完成，保存后更换为新的授权')).toBeNull();
  expect(screen.getByRole('alert').textContent).toMatch(/服务重启.*刷新.*核对当前账号和工作区.*身份匹配且连接仍停用/);
});

it.each([
  ['success', '授权已完成。'],
  ['identity_conflict', '连接身份已变更，请重新读取连接'],
  ['authorization_failed', '授权失败'],
] as const)('提交身份后重订阅同一会话，处理 %s 快照时不重复交付授权', async (status, message) => {
  const first = start();
  const next = start();
  vi.spyOn(api, 'prepareOAuthIdentity').mockResolvedValue(first);
  vi.mocked(api.startOAuthRebind).mockResolvedValueOnce(next);
  const pending = deferred<OAuthSessionInfo>();
  const watch = vi.spyOn(api, 'watchOAuthSession')
    .mockReturnValueOnce(pending.promise)
    .mockResolvedValueOnce(status === 'success' ? success(first.sessionId)
      : { ...metadata, sessionId: first.sessionId, status: 'error', code: status })
    .mockImplementation(async id => success(id, 5));
  const authorized = vi.fn();
  const reset = vi.fn();
  function Editor() {
    const [committed, setCommitted] = useState(false);
    return <>
      <OAuthAuthorization {...props}
        identityChange={committed ? undefined : { accountId: 7, siteId: 3, expectedRevision: 1 }}
        rebindAccountId={committed ? 7 : undefined} expectedIdentityRevision={committed ? 4 : 1}
        onAuthorized={authorized} onReset={reset} />
      <button onClick={() => setCommitted(true)}>保存</button>
    </>;
  }
  renderPage(<Editor />);
  press('开始 OAuth 授权');
  await screen.findByText('等待授权完成…');
  act(() => watch.mock.calls[0]![1]!.onPrepared!({ ...metadata, sessionId: first.sessionId, status: 'prepared' }));
  reset.mockClear();
  press('保存');
  await screen.findByText(message);
  expect(watch.mock.calls.map(([id]) => id)).toEqual([first.sessionId, first.sessionId]);
  expect(authorized).toHaveBeenCalledExactlyOnceWith({ sessionId: first.sessionId, accountId: 7, prepared: true });
  expect(reset).toHaveBeenCalledTimes(status === 'success' ? 0 : 1);

  press('重新开始授权');
  await waitFor(() => expect(authorized).toHaveBeenCalledTimes(2));
  expect(authorized).toHaveBeenLastCalledWith({ accountId: 7, sessionId: next.sessionId, prepared: false, identityRevision: 5 });
});
