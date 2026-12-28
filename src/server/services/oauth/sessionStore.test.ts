import { getEventListeners } from 'node:events';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { oauthSessionEventSchema, type OAuthSessionEvent } from '../../../shared/oauthSession.js';
import {
  createOauthSession, getOauthSessionSnapshot, getOauthSessionStats, markOauthSessionError,
  markOauthSessionPrepared, markOauthSessionSuccess, shutdownOauthSessions, subscribeOauthSession,
} from './sessionStore.js';

const create = () => createOauthSession({
  provider: 'codex', redirectUri: 'http://localhost:1455/auth/callback', proxyUrl: 'http://proxy-secret@localhost',
  identityChange: { accountId: 3, siteId: 4, expectedRevision: 5, adminFingerprint: 'admin-secret' },
});
const result = { accountId: 3, siteId: 4, identityRevision: 6 };
const exchange = { accessToken: 'access-secret', refreshToken: 'refresh-secret', idToken: 'id-secret' };
const idle = { listeners: 0, timers: 0 };

describe('OAuth 授权会话订阅', () => {
  beforeEach(() => { vi.useFakeTimers(); });
  afterEach(() => {
    shutdownOauthSessions();
    expect(vi.getTimerCount()).toBe(0);
    vi.useRealTimers();
  });

  it('先登记再取快照，慢订阅者也依次收到同一时刻的准备和提交结果', async () => {
    const { state, sessionId, codeVerifier } = create();
    expect(sessionId).not.toBe(state);
    expect(getOauthSessionSnapshot(state)).toBeNull();
    const release = Promise.withResolvers<void>();
    const events: OAuthSessionEvent[] = [];
    subscribeOauthSession(sessionId, async (event) => {
      events.push(oauthSessionEventSchema.parse(event));
      if (events.length === 1) await release.promise;
    });
    markOauthSessionPrepared(state, exchange);
    const prepared = getOauthSessionSnapshot(sessionId);
    markOauthSessionSuccess(state, result);
    markOauthSessionError(state, 'late-secret');
    await vi.advanceTimersByTimeAsync(0);
    expect(events).toHaveLength(1);
    release.resolve();
    await vi.advanceTimersByTimeAsync(0);
    expect(events).toMatchObject([
      { type: 'snapshot', session: { sessionId, status: 'pending', revision: 1 } },
      { type: 'snapshot', session: { sessionId, status: 'prepared', revision: 2 } },
      { type: 'snapshot', session: { sessionId, status: 'success', revision: 3, ...result } },
    ]);
    expect(events[1]).toEqual({ type: 'snapshot', session: prepared });
    for (const secret of [state, codeVerifier, 'secret', 'codeVerifier', 'preparedExchange', 'state', 'proxyUrl']) {
      expect(JSON.stringify(events)).not.toContain(secret);
    }
    expect(getOauthSessionStats()).toMatchObject(idle);
  });

  it.each(['success', 'error'] as const)('晚订阅立即返回唯一 %s 终态，拒绝重写和泄露原始错误', async (status) => {
    const { state, sessionId } = create();
    if (status === 'error') markOauthSessionError(state, 'provider-secret ' + state);
    else markOauthSessionSuccess(state, result);
    markOauthSessionSuccess(state, { ...result, accountId: 999 });
    const listener = vi.fn();
    subscribeOauthSession(sessionId, listener, { afterRevision: 2 });
    await vi.advanceTimersByTimeAsync(0);
    expect(listener).toHaveBeenCalledExactlyOnceWith({ type: 'snapshot', session: getOauthSessionSnapshot(sessionId) });
    const snapshot = listener.mock.calls[0][0].session;
    expect(snapshot).toMatchObject({ status, revision: 2, ...(status === 'success' && result) });
    expect(JSON.stringify(snapshot)).not.toContain(state);
    expect(JSON.stringify(snapshot)).not.toContain('provider-secret');
    expect(getOauthSessionStats()).toMatchObject(idle);
  });

  it('到期主动通知，晚订阅及未知会话明确无法核实，不回显查询参数', async () => {
    const { sessionId, expiresAt, state } = create();
    const listener = vi.fn();
    subscribeOauthSession(sessionId, listener, { afterRevision: 1 });
    await vi.advanceTimersByTimeAsync(Date.parse(expiresAt) - Date.now());
    expect(listener).toHaveBeenCalledExactlyOnceWith({ type: 'not_found' });
    expect(getOauthSessionSnapshot(sessionId)).toBeNull();
    expect(markOauthSessionSuccess(state, result)).toBeNull();
    subscribeOauthSession(sessionId, listener);
    subscribeOauthSession(state, listener);
    await vi.advanceTimersByTimeAsync(0);
    expect(listener.mock.calls).toEqual(Array(3).fill([{ type: 'not_found' }]));
    expect(getOauthSessionStats()).toEqual({ sessions: 0, ...idle });
  });

  it('同步抛错和异步拒绝只断开各自的订阅', async () => {
    const { sessionId, state } = create();
    const listener = vi.fn();
    subscribeOauthSession(sessionId, () => { throw new Error('disconnect'); });
    subscribeOauthSession(sessionId, async () => { throw new Error('disconnect'); });
    subscribeOauthSession(sessionId, listener);
    await vi.advanceTimersByTimeAsync(0);
    expect(getOauthSessionStats()).toMatchObject({ listeners: 1, timers: 1 });
    markOauthSessionSuccess(state, result);
    await vi.advanceTimersByTimeAsync(0);
    expect(listener).toHaveBeenCalledTimes(2);
    expect(getOauthSessionStats()).toMatchObject(idle);
  });

  it('取消观察不取消授权，退出清空已排队的通知、监听、信号和到期定时器', async () => {
    const { sessionId, state } = create();
    const listener = vi.fn();
    const abort = new AbortController();
    const other = new AbortController();
    subscribeOauthSession(sessionId, listener, { signal: abort.signal });
    const unsubscribe = subscribeOauthSession(sessionId, listener, { signal: other.signal });
    expect(getOauthSessionStats()).toMatchObject({ listeners: 2, timers: 1 });
    abort.abort();
    unsubscribe();
    unsubscribe();
    subscribeOauthSession(sessionId, listener, { signal: abort.signal });
    expect(getEventListeners(other.signal, 'abort')).toHaveLength(0);
    expect(getOauthSessionStats()).toEqual({ sessions: 1, ...idle });
    subscribeOauthSession(sessionId, listener, { signal: other.signal });
    markOauthSessionSuccess(state, result);
    subscribeOauthSession(create().sessionId, listener);
    shutdownOauthSessions();
    await vi.advanceTimersByTimeAsync(0);
    expect(listener).not.toHaveBeenCalled();
    expect(getEventListeners(other.signal, 'abort')).toHaveLength(0);
    expect(getOauthSessionStats()).toEqual({ sessions: 0, ...idle });
  });
});
