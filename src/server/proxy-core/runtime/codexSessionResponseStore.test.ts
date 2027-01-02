import { afterEach, describe, expect, it, vi } from 'vitest';
import { config } from '../../config.js';
import { withConfig } from '../../test-fixtures/withConfig.js';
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
  resetCodexSessionResponseStore();
});

describe('codexSessionResponseStore', () => {
  const minTtlMs = 5 * 60 * 1000;

  it('读取最早写入的会话后，超过容量仍然先淘汰它', () => {
    for (let index = 0; index < 10_000; index += 1) {
      setCodexSessionResponseId(`session-${index}`, `resp-${index}`);
    }

    expect(getCodexSessionResponseId('session-0')).toBe('resp-0');
    setCodexSessionResponseId('session-10000', 'resp-10000');

    expect(getCodexSessionResponseId('session-0')).toBeNull();
    expect(getCodexSessionResponseId('session-1')).toBe('resp-1');
    expect(getCodexSessionResponseId('session-10000')).toBe('resp-10000');
  });

  it('namespaces identical downstream session ids by channel scope', () => {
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
  });

  it('跨通道续接按下游密钥隔离，保留 ID 中的冒号和分隔符', () => {
    const sessionId = 'same|session:id';
    const key = buildCodexSessionResponseStoreKey({ sessionId, channelId: 2, downstreamKeyId: 7 });
    setCodexSessionResponseId(key, 'resp_a');
    expect(getCodexSessionResponseId(buildCodexSessionResponseStoreKey({ sessionId, downstreamKeyId: 8 }))).toBeNull();
    expect(getCodexSessionResponseId(buildCodexSessionResponseStoreKey({ sessionId: '7:' + sessionId }))).toBeNull();
    const next = buildCodexSessionResponseStoreKey({ sessionId, channelId: 3, downstreamKeyId: 7 });
    expect(getCodexSessionResponseId(next)).toBe('resp_a');
  });

  it('falls back to the bare downstream session id across channel scope drift', () => {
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
  });

  it('切换通道时只清理同一会话的旧范围，保留相似 ID 和普通字符串键', () => {
    const first = buildCodexSessionResponseStoreKey({ sessionId: 'shared', channelId: 1 });
    const second = buildCodexSessionResponseStoreKey({ sessionId: 'shared', channelId: 2 });
    const similar = buildCodexSessionResponseStoreKey({ sessionId: 'shared-x', channelId: 1 });
    const plain = 'other:1|session:shared';
    setCodexSessionResponseId(first, 'first');
    setCodexSessionResponseId(second, 'second');
    setCodexSessionResponseId(similar, 'similar');
    setCodexSessionResponseId(plain, 'plain');

    const next = buildCodexSessionResponseStoreKey({ sessionId: 'shared', channelId: 3 });
    expect(getCodexSessionResponseId(next)).toBe('second');
    // 移除两个裸键，确认保留下来的是准确的范围键。
    clearCodexSessionResponseId('session:shared');
    clearCodexSessionResponseId('session:shared-x');
    expect(getCodexSessionResponseId(first)).toBeNull();
    expect(getCodexSessionResponseId(second)).toBeNull();
    expect(getCodexSessionResponseId(similar)).toBe('similar');
    expect(getCodexSessionResponseId(plain)).toBe('plain');
  });

  it('读取旧范围时一并续期裸会话键，保留它指向的新响应', () => {
    vi.useFakeTimers();
    withConfig({ proxyStickySessionTtlMs: minTtlMs });
    const key = buildCodexSessionResponseStoreKey({ sessionId: 'shared', channelId: 1 });
    setCodexSessionResponseId(key, 'old');
    setCodexSessionResponseId('session:shared', 'new');

    vi.advanceTimersByTime(minTtlMs - 1);
    expect(getCodexSessionResponseId(key)).toBe('old');
    vi.advanceTimersByTime(1);
    expect(getCodexSessionResponseId('session:shared')).toBe('new');
  });

  it('does not collapse distinct downstream sessions when scoped session ids contain delimiters', () => {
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
  });

  it('clears the bare downstream session fallback when removing a scoped continuation id', () => {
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
  });

  it.each([
    ['resp_old', 'resp_old', null, null],
    ['resp_old', 'resp_new', 'resp_new', 'resp_new'],
    ['resp_new', 'resp_old', 'resp_new', null],
    ['resp_new', 'resp_new', 'resp_new', 'resp_new'],
  ] as const)('按被拒 ID 分别清理范围键 %s 和裸会话键 %s', (scoped, bare, nextScoped, nextBare) => {
    const key = buildCodexSessionResponseStoreKey({ sessionId: 'shared', channelId: 11 });
    const fallback = buildCodexSessionResponseStoreKey({ sessionId: 'shared' });
    setCodexSessionResponseId(key, scoped);
    setCodexSessionResponseId(fallback, bare);
    clearCodexSessionResponseId(key, 'resp_old');
    expect(getCodexSessionResponseId(fallback)).toBe(nextBare);
    expect(getCodexSessionResponseId(key)).toBe(nextScoped);
  });

  it('清理旧范围键时保留并发写入裸会话键的同值新条目', () => {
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
  });

  it('最先写入的会话续期后，同批的其他会话仍然准时过期', () => {
    vi.useFakeTimers();
    withConfig({ proxyStickySessionTtlMs: minTtlMs });
    setCodexSessionResponseId('a', 'resp-a');
    setCodexSessionResponseId('b', 'resp-b');

    vi.advanceTimersByTime(minTtlMs / 2);
    expect(getCodexSessionResponseId('a')).toBe('resp-a');
    vi.advanceTimersByTime(minTtlMs / 2);
    setCodexSessionResponseId('c', 'resp-c');

    expect(getCodexSessionResponseId('a')).toBe('resp-a');
    expect(getCodexSessionResponseId('b')).toBeNull();
  });

  it('时钟回拨后写入的会话可以比先写入的会话更早过期', () => {
    vi.useFakeTimers();
    withConfig({ proxyStickySessionTtlMs: minTtlMs });
    vi.setSystemTime(1_000);
    setCodexSessionResponseId('a', 'resp-a');
    vi.setSystemTime(0);
    setCodexSessionResponseId('b', 'resp-b');

    vi.setSystemTime(minTtlMs);
    expect(getCodexSessionResponseId('b')).toBeNull();
    expect(getCodexSessionResponseId('a')).toBe('resp-a');
  });

  it('缩短会话有效期后清理已到期的条目，调长时不会让旧条目重新生效', () => {
    vi.useFakeTimers();
    withConfig({ proxyStickySessionTtlMs: 2 * minTtlMs });
    setCodexSessionResponseId('a', 'resp-a');

    vi.advanceTimersByTime(minTtlMs);
    config.proxyStickySessionTtlMs = minTtlMs;
    expect(getCodexSessionResponseId('missing')).toBeNull();
    config.proxyStickySessionTtlMs = 2 * minTtlMs;
    expect(getCodexSessionResponseId('a')).toBeNull();
  });

  it('粘性会话配置不足五分钟时，续接 ID 仍保留五分钟', () => {
    vi.useFakeTimers();
    withConfig({ proxyStickySessionTtlMs: 30_000 });
    setCodexSessionResponseId('session-expire', 'resp-expire');
    vi.advanceTimersByTime(minTtlMs - 1);
    expect(getCodexSessionResponseId('session-expire')).toBe('resp-expire');

    vi.advanceTimersByTime(minTtlMs + 1);

    expect(getCodexSessionResponseId('session-expire')).toBeNull();
  });

  it('读取会话按配置的有效期续期', () => {
    vi.useFakeTimers();
    const ttlMs = 2 * minTtlMs;
    withConfig({ proxyStickySessionTtlMs: ttlMs });
    setCodexSessionResponseId('session-touch', 'resp-touch');

    vi.advanceTimersByTime(ttlMs - 1_000);
    expect(getCodexSessionResponseId('session-touch')).toBe('resp-touch');

    vi.advanceTimersByTime(2_000);
    expect(getCodexSessionResponseId('session-touch')).toBe('resp-touch');

    vi.advanceTimersByTime(ttlMs + 1);
    expect(getCodexSessionResponseId('session-touch')).toBeNull();
  });
});
