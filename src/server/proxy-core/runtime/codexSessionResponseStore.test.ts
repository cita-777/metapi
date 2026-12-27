import { afterEach, describe, expect, it, vi } from 'vitest';
import { config } from '../../config.js';
import {
  buildCodexSessionResponseStoreKey,
  clearCodexSessionResponseId,
  getCodexSessionResponseId,
  prepareCodexSessionResponseCleanup,
  rememberCodexSessionResponseId,
  resetCodexSessionResponseStore,
  setCodexSessionResponseId,
} from './codexSessionResponseStore.js';

afterEach(() => {
  vi.useRealTimers();
});

describe('codexSessionResponseStore', () => {
  it('evicts the oldest session id when the store exceeds the cap', () => {
    resetCodexSessionResponseStore();

    for (let index = 0; index <= 10_000; index += 1) {
      setCodexSessionResponseId(`session-${index}`, `resp-${index}`);
    }

    expect(getCodexSessionResponseId('session-0')).toBeNull();
    expect(getCodexSessionResponseId('session-1')).toBe('resp-1');
    expect(getCodexSessionResponseId('session-10000')).toBe('resp-10000');

    resetCodexSessionResponseStore();
  });

  it('namespaces identical downstream session ids by channel scope', () => {
    resetCodexSessionResponseStore();

    const keyA = buildCodexSessionResponseStoreKey({
      sessionId: 'session-1',
      siteId: 10,
      accountId: 20,
      channelId: 30,
    });
    const keyB = buildCodexSessionResponseStoreKey({
      sessionId: 'session-1',
      siteId: 10,
      accountId: 21,
      channelId: 31,
    });

    setCodexSessionResponseId(keyA, 'resp-a');
    setCodexSessionResponseId(keyB, 'resp-b');

    expect(getCodexSessionResponseId(keyA)).toBe('resp-a');
    expect(getCodexSessionResponseId(keyB)).toBe('resp-b');

    resetCodexSessionResponseStore();
  });

  it('falls back to the bare downstream session id across channel scope drift', () => {
    resetCodexSessionResponseStore();

    const originalScopedKey = buildCodexSessionResponseStoreKey({
      sessionId: 'session-drift',
      siteId: 10,
      accountId: 20,
      channelId: 30,
    });
    const driftedScopedKey = buildCodexSessionResponseStoreKey({
      sessionId: 'session-drift',
      siteId: 10,
      accountId: 21,
      channelId: 31,
    });

    setCodexSessionResponseId(originalScopedKey, 'resp-drift');

    expect(getCodexSessionResponseId(originalScopedKey)).toBe('resp-drift');
    expect(getCodexSessionResponseId(driftedScopedKey)).toBe('resp-drift');

    resetCodexSessionResponseStore();
  });

  it('does not collapse distinct downstream sessions when scoped session ids contain delimiters', () => {
    resetCodexSessionResponseStore();

    const delimitedScopedKey = buildCodexSessionResponseStoreKey({
      sessionId: 'session-delimited|tail',
      siteId: 10,
      accountId: 20,
      channelId: 30,
    });
    const delimitedDriftedScopedKey = buildCodexSessionResponseStoreKey({
      sessionId: 'session-delimited|tail',
      siteId: 10,
      accountId: 21,
      channelId: 31,
    });
    const plainScopedKey = buildCodexSessionResponseStoreKey({
      sessionId: 'session-delimited',
      siteId: 10,
      accountId: 22,
      channelId: 32,
    });

    setCodexSessionResponseId(delimitedScopedKey, 'resp-delimited');
    setCodexSessionResponseId(plainScopedKey, 'resp-plain');

    expect(getCodexSessionResponseId(delimitedDriftedScopedKey)).toBe('resp-delimited');
    expect(getCodexSessionResponseId(plainScopedKey)).toBe('resp-plain');

    resetCodexSessionResponseStore();
  });

  it('clears the bare downstream session fallback when removing a scoped continuation id', () => {
    resetCodexSessionResponseStore();

    const originalScopedKey = buildCodexSessionResponseStoreKey({
      sessionId: 'session-clear',
      siteId: 10,
      accountId: 20,
      channelId: 30,
    });
    const driftedScopedKey = buildCodexSessionResponseStoreKey({
      sessionId: 'session-clear',
      siteId: 10,
      accountId: 21,
      channelId: 31,
    });

    setCodexSessionResponseId(originalScopedKey, 'resp-clear');
    clearCodexSessionResponseId(originalScopedKey);

    expect(getCodexSessionResponseId(originalScopedKey)).toBeNull();
    expect(getCodexSessionResponseId(driftedScopedKey)).toBeNull();

    resetCodexSessionResponseStore();
  });

  it.each([
    ['resp_old', 'resp_old', null, null],
    ['resp_old', 'resp_new', 'resp_new', 'resp_new'],
    ['resp_new', 'resp_old', 'resp_new', null],
    ['resp_new', 'resp_new', 'resp_new', 'resp_new'],
  ] as const)('按被拒 ID 分别清理范围键 %s 和裸会话键 %s', (scoped, bare, nextScoped, nextBare) => {
    resetCodexSessionResponseStore();
    const key = buildCodexSessionResponseStoreKey({ sessionId: 'shared', channelId: 11 });
    const fallback = buildCodexSessionResponseStoreKey({ sessionId: 'shared' });
    setCodexSessionResponseId(key, scoped);
    setCodexSessionResponseId(fallback, bare);
    clearCodexSessionResponseId(key, 'resp_old');
    expect(getCodexSessionResponseId(fallback)).toBe(nextBare);
    expect(getCodexSessionResponseId(key)).toBe(nextScoped);
  });

  it('清理旧范围键时保留并发写入裸会话键的同值新条目', () => {
    resetCodexSessionResponseStore();
    const key = buildCodexSessionResponseStoreKey({ sessionId: 'shared', channelId: 11 });
    const fallback = buildCodexSessionResponseStoreKey({ sessionId: 'shared' });
    setCodexSessionResponseId(key, 'resp_old');
    const clearOld = prepareCodexSessionResponseCleanup(key);
    setCodexSessionResponseId(fallback, 'resp_old');
    clearOld();
    expect(getCodexSessionResponseId(fallback)).toBe('resp_old');
    // 去掉回退值才能单独检查范围键。
    clearCodexSessionResponseId(fallback);
    expect(getCodexSessionResponseId(key)).toBeNull();
  });

  it('带错误的完成帧不能覆盖或清除并发请求写入的续接 ID', () => {
    resetCodexSessionResponseStore();
    const key = buildCodexSessionResponseStoreKey({ sessionId: 'shared', channelId: 11 });
    const fallback = buildCodexSessionResponseStoreKey({ sessionId: 'shared' });
    const failed = {
      type: 'response.completed',
      response: { id: 'resp_bad', status: 'completed', error: { message: 'failed' } },
    };
    rememberCodexSessionResponseId(key, failed);
    expect(getCodexSessionResponseId(key)).toBeNull();
    setCodexSessionResponseId(key, 'resp_old');
    const clearOld = prepareCodexSessionResponseCleanup(key);
    rememberCodexSessionResponseId(key, { type: 'response.completed', response: { id: 'resp_new' } });
    setCodexSessionResponseId(fallback, 'resp_concurrent');
    rememberCodexSessionResponseId(key, failed);
    clearOld();
    expect(getCodexSessionResponseId(key)).toBe('resp_new');
    expect(getCodexSessionResponseId(fallback)).toBe('resp_concurrent');
  });

  it('未确认完成只清除旧条目，保留本轮或并发会话写回的 ID', () => {
    resetCodexSessionResponseStore();
    const key = buildCodexSessionResponseStoreKey({ sessionId: 'shared', channelId: 11 });
    const fallback = buildCodexSessionResponseStoreKey({ sessionId: 'shared' });
    setCodexSessionResponseId(key, 'resp_old');
    const clearOld = prepareCodexSessionResponseCleanup(key);
    setCodexSessionResponseId(fallback, 'resp_concurrent');
    clearOld();
    expect(getCodexSessionResponseId(key)).toBe('resp_concurrent');
    const clearNext = prepareCodexSessionResponseCleanup(key);
    setCodexSessionResponseId(key, 'resp_new');
    clearNext();
    expect(getCodexSessionResponseId(fallback)).toBe('resp_new');
    expect(getCodexSessionResponseId(key)).toBe('resp_new');
  });

  it('keeps the latest continuation id when the same downstream session drifts back to an earlier scope', () => {
    resetCodexSessionResponseStore();

    const originalScopedKey = buildCodexSessionResponseStoreKey({
      sessionId: 'session-roundtrip',
      siteId: 10,
      accountId: 20,
      channelId: 30,
    });
    const driftedScopedKey = buildCodexSessionResponseStoreKey({
      sessionId: 'session-roundtrip',
      siteId: 10,
      accountId: 21,
      channelId: 31,
    });

    setCodexSessionResponseId(originalScopedKey, 'resp-roundtrip-1');

    expect(getCodexSessionResponseId(driftedScopedKey)).toBe('resp-roundtrip-1');

    setCodexSessionResponseId(driftedScopedKey, 'resp-roundtrip-2');

    expect(getCodexSessionResponseId(driftedScopedKey)).toBe('resp-roundtrip-2');
    expect(getCodexSessionResponseId(originalScopedKey)).toBe('resp-roundtrip-2');

    resetCodexSessionResponseStore();
  });

  it('expires remembered continuation ids after the sticky-session TTL window', () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-04-09T00:00:00Z'));
    resetCodexSessionResponseStore();

    setCodexSessionResponseId('session-expire', 'resp-expire');
    expect(getCodexSessionResponseId('session-expire')).toBe('resp-expire');

    vi.advanceTimersByTime(Math.max(5 * 60 * 1000, Math.trunc(config.proxyStickySessionTtlMs || 0)) + 1);

    expect(getCodexSessionResponseId('session-expire')).toBeNull();

    resetCodexSessionResponseStore();
  });

  it('refreshes the remembered continuation TTL when an active session reads it', () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-04-09T00:00:00Z'));
    resetCodexSessionResponseStore();

    const ttlMs = Math.max(5 * 60 * 1000, Math.trunc(config.proxyStickySessionTtlMs || 0));
    setCodexSessionResponseId('session-touch', 'resp-touch');

    vi.advanceTimersByTime(ttlMs - 1_000);
    expect(getCodexSessionResponseId('session-touch')).toBe('resp-touch');

    vi.advanceTimersByTime(2_000);
    expect(getCodexSessionResponseId('session-touch')).toBe('resp-touch');

    vi.advanceTimersByTime(ttlMs + 1);
    expect(getCodexSessionResponseId('session-touch')).toBeNull();

    resetCodexSessionResponseStore();
  });
});
