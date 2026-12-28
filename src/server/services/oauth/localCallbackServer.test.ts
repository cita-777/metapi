import '../../test-fixtures/isolatedDb.js';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AccountUpdateConflictError } from '../accountIdentityTransaction.js';
import {
  startOAuthLoopbackCallbackServer,
  stopOAuthLoopbackCallbackServers,
} from './localCallbackServer.js';

describe('oauth loopback callback server', () => {
  afterEach(async () => {
    await stopOAuthLoopbackCallbackServers();
  });

  it('accepts codex oauth callback requests and closes the popup on success', async () => {
    const callbackHandler = vi.fn(async () => ({ accountId: 12, siteId: 34 }));
    const started = await startOAuthLoopbackCallbackServer('codex', {
      callbackHandler,
      port: 0,
    });

    const response = await fetch(`${started.origin}/auth/callback?state=test-state&code=test-code`);
    const body = await response.text();

    expect(response.status).toBe(200);
    expect(callbackHandler).toHaveBeenCalledWith({
      provider: 'codex',
      state: 'test-state',
      code: 'test-code',
      error: undefined,
    });
    expect(body).toContain('window.close()');
  });

  it('回调地址无法解析时返回 400，监听器继续处理下一次回调', async () => {
    const callbackHandler = vi.fn(async () => ({ accountId: 12, siteId: 34 }));
    const started = await startOAuthLoopbackCallbackServer('codex', { callbackHandler, port: 0 });
    const invalid = await fetch(`${started.origin}//`);
    expect(invalid.status).toBe(400);
    expect(callbackHandler).not.toHaveBeenCalled();
    const valid = await fetch(`${started.origin}/auth/callback`);
    expect(valid.status).toBe(200);
    expect(callbackHandler).toHaveBeenCalledTimes(1);
  });

  it('不将存在歧义的提供方回调传给凭据交换流程', async () => {
    const callbackHandler = vi.fn();
    const started = await startOAuthLoopbackCallbackServer('codex', { callbackHandler, port: 0 });
    for (const extra of ['state=other', 'code=other', 'error=denied']) {
      const response = await fetch(started.origin + started.path + '?state=fixture&code=secret&' + extra);
      expect(response.status).toBe(400);
      expect(await response.text()).not.toContain('secret');
    }
    expect(callbackHandler).not.toHaveBeenCalled();
  });

  it('本地回调遇到站点变更时返回 409，网页不展示内部错误', async () => {
    const message = '验证期间站点已变更，请重新打开表单';
    const started = await startOAuthLoopbackCallbackServer('codex', {
      port: 0, callbackHandler: async () => { throw new AccountUpdateConflictError(message); },
    });
    const response = await fetch(started.origin + started.path);
    const body = await response.text();
    expect(response.status).toBe(409);
    expect(body).toContain('OAuth 授权失败');
    expect(body).not.toContain(message);
  });

  it('renders a stable error page when oauth completion fails', async () => {
    const callbackHandler = vi.fn(async () => {
      throw new Error('oauth failed');
    });
    const started = await startOAuthLoopbackCallbackServer('claude', {
      callbackHandler,
      port: 0,
    });

    const response = await fetch(`${started.origin}/callback?state=test-state&code=test-code`);
    const body = await response.text();

    expect(response.status).toBe(500);
    expect(body).toContain('OAuth 授权失败');
    expect(body).not.toContain('oauth failed');
  });
});
