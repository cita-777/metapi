import { withConfig } from '../test-fixtures/withConfig.js';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { config } from '../config.js';
import { createLogicalRequestLifecycle, runWithLogicalRequest } from '../proxy-core/logicalRequestLifecycle.js';
import {
  proxyChannelCoordinator,
  resetProxyChannelCoordinatorState,
} from './proxyChannelCoordinator.js';

describe('proxyChannelCoordinator', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    withConfig({
      proxyStickySessionEnabled: true,
      proxyStickySessionTtlMs: 31_000,
      proxySessionChannelConcurrencyLimit: 1,
      proxySessionChannelQueueWaitMs: 200,
      proxySessionChannelLeaseTtlMs: 100,
      proxySessionChannelLeaseKeepaliveMs: 30,
    });
    resetProxyChannelCoordinatorState();
  });

  afterEach(() => {
    resetProxyChannelCoordinatorState();
    vi.useRealTimers();
  });

  it('stores sticky bindings for session-scoped channels and expires them by ttl', async () => {
    const key = proxyChannelCoordinator.buildStickySessionKey({
      clientKind: 'codex',
      sessionId: 'turn-123',
      requestedModel: 'gpt-5.2',
      downstreamPath: '/v1/responses',
      downstreamApiKeyId: 9,
    });

    proxyChannelCoordinator.bindStickyChannel(key, 42);
    expect(proxyChannelCoordinator.getStickyChannelId(key)).toBe(42);

    await vi.advanceTimersByTimeAsync(31_100);
    expect(proxyChannelCoordinator.getStickyChannelId(key)).toBeNull();
  });

  it('重绑只延长当前会话，旧通道的清理不影响新绑定', () => {
    const start = Date.now();
    proxyChannelCoordinator.bindStickyChannel('a', 1);
    proxyChannelCoordinator.bindStickyChannel('b', 2);
    vi.setSystemTime(start + 1_000);
    proxyChannelCoordinator.bindStickyChannel('a', 3);
    proxyChannelCoordinator.clearStickyChannel('a', 1);

    expect(proxyChannelCoordinator.getStickyChannelId('a', start + 31_000)).toBe(3);
    // 检查 a 时已过期的 b，不能因随后回拨时钟而恢复。
    expect(proxyChannelCoordinator.getStickyChannelId('b', start)).toBeNull();
    expect(proxyChannelCoordinator.getStickyChannelId('a', start + 32_000)).toBeNull();
  });

  it('缩短 TTL 和回拨时钟后，各绑定仍按写入时的期限过期', () => {
    const start = Date.now();
    config.proxyStickySessionTtlMs = 60_000;
    proxyChannelCoordinator.bindStickyChannel('long', 1);
    config.proxyStickySessionTtlMs = 30_000;
    proxyChannelCoordinator.bindStickyChannel('short', 2);
    vi.setSystemTime(start - 1_000);
    proxyChannelCoordinator.bindStickyChannel('earlier', 3);

    expect(proxyChannelCoordinator.getStickyChannelId('long', start + 29_000)).toBe(1);
    expect(proxyChannelCoordinator.getStickyChannelId('earlier', start)).toBeNull();
    expect(proxyChannelCoordinator.getStickyChannelId('short', start + 29_999)).toBe(2);
    expect(proxyChannelCoordinator.getStickyChannelId('short', start + 30_000)).toBeNull();
    expect(proxyChannelCoordinator.getStickyChannelId('long', start + 59_999)).toBe(1);
    expect(proxyChannelCoordinator.getStickyChannelId('long', start + 60_000)).toBeNull();
  });

  it('stores sticky bindings for API key channels without requiring account session credentials', () => {
    const key = proxyChannelCoordinator.buildStickySessionKey({
      clientKind: 'codex',
      sessionId: 'turn-456',
      requestedModel: 'gpt-5.2',
      downstreamPath: '/v1/responses',
      downstreamApiKeyId: 9,
    });

    proxyChannelCoordinator.bindStickyChannel(key, 42);
    expect(proxyChannelCoordinator.getStickyChannelId(key)).toBe(42);
  });

  it('isolates session bindings by downstream key and clears failed channels', () => {
    const key = proxyChannelCoordinator.buildStickySessionKey({
      clientKind: 'codex',
      sessionId: 'turn-oauth-structured',
      requestedModel: 'gpt-5.2',
      downstreamPath: '/v1/responses',
      downstreamApiKeyId: 9,
    });

    proxyChannelCoordinator.bindStickyChannel(key, 42);
    const otherKey = proxyChannelCoordinator.buildStickySessionKey({
      clientKind: 'codex', sessionId: 'turn-oauth-structured', requestedModel: 'gpt-5.2',
      downstreamPath: '/v1/responses', downstreamApiKeyId: 10,
    });
    expect(proxyChannelCoordinator.getStickyChannelId(otherKey)).toBeNull();
    expect(proxyChannelCoordinator.getStickyChannelId(key)).toBe(42);
    proxyChannelCoordinator.clearStickyChannel(key, 42);
    expect(proxyChannelCoordinator.getStickyChannelId(key)).toBeNull();
  });

  it('requires a downstream session and honors disabled sticky routing', () => {
    expect(proxyChannelCoordinator.buildStickySessionKey({ requestedModel: 'gpt-5.2', downstreamPath: '/v1/responses' })).toBeNull();
    proxyChannelCoordinator.bindStickyChannel(null, 42);
    expect(proxyChannelCoordinator.getStickyChannelId(null)).toBeNull();
    config.proxyStickySessionEnabled = false;
    proxyChannelCoordinator.bindStickyChannel('disabled-sticky', 42);
    expect(proxyChannelCoordinator.getStickyChannelId('disabled-sticky')).toBeNull();
  });

  it('queues requests behind the active lease and grants the next waiter after release', async () => {
    const first = await proxyChannelCoordinator.acquireChannelLease({
      channelId: 11,
      accountExtraConfig: JSON.stringify({ credentialMode: 'session' }),
    });
    expect(first.status).toBe('acquired');
    if (first.status !== 'acquired') return;

    let secondSettled = false;
    const secondPromise = proxyChannelCoordinator.acquireChannelLease({
      channelId: 11,
      accountExtraConfig: JSON.stringify({ credentialMode: 'session' }),
    }).then((result) => {
      secondSettled = true;
      return result;
    });

    await vi.advanceTimersByTimeAsync(50);
    expect(secondSettled).toBe(false);

    first.lease.release();
    await vi.advanceTimersByTimeAsync(0);

    const second = await secondPromise;
    expect(second.status).toBe('acquired');
    if (second.status === 'acquired') {
      second.lease.release();
    }
  });

  it.each(['channel', 'site'])('%s 租约在中止回调中同步释放时，按顺序交给仍在等待的请求', async (scope) => {
    const acquire = () => scope === 'channel'
      ? proxyChannelCoordinator.acquireChannelLease({ channelId: 11, accountOauthProvider: 'codex' })
      : proxyChannelCoordinator.acquireSiteLease({ siteId: 91, maxConcurrency: 1 });
    const held = await acquire();
    if (held.status !== 'acquired') throw new Error('未取得初始租约');
    const lifecycle = createLogicalRequestLifecycle();
    try {
      // 先注册释放回调，确保唤醒队列时，已中止的等待者还没来得及自行出队。
      lifecycle.signal.addEventListener('abort', held.lease.release, { once: true });
      const pending = Promise.allSettled([
        runWithLogicalRequest(lifecycle, acquire), acquire(),
        runWithLogicalRequest(lifecycle, acquire), acquire(),
      ]);
      lifecycle.terminate('client_abort');
      await vi.advanceTimersByTimeAsync(config.proxySessionChannelQueueWaitMs);
      const results = await pending;
      for (const result of results) {
        if (result.status === 'fulfilled' && result.value.status === 'acquired') result.value.lease.release();
      }
      const aborted = { status: 'rejected', reason: { cause: 'client_abort' } };
      expect(results).toMatchObject([
        aborted, { status: 'fulfilled', value: { status: 'acquired' } },
        aborted, { status: 'fulfilled', value: { status: 'timeout' } },
      ]);
    } finally {
      lifecycle.release();
      held.lease.release();
    }
  });

  it('times out queued requests when no slot becomes available', async () => {
    const first = await proxyChannelCoordinator.acquireChannelLease({
      channelId: 11,
      accountExtraConfig: JSON.stringify({ credentialMode: 'session' }),
    });
    expect(first.status).toBe('acquired');
    if (first.status !== 'acquired') return;

    const secondPromise = proxyChannelCoordinator.acquireChannelLease({
      channelId: 11,
      accountExtraConfig: JSON.stringify({ credentialMode: 'session' }),
    });

    await vi.advanceTimersByTimeAsync(250);
    await expect(secondPromise).resolves.toEqual({
      status: 'timeout',
      waitMs: 200,
    });

    first.lease.release();
  });

  it('keeps active leases alive until they are explicitly released', async () => {
    const first = await proxyChannelCoordinator.acquireChannelLease({
      channelId: 11,
      accountExtraConfig: JSON.stringify({ credentialMode: 'session' }),
    });
    expect(first.status).toBe('acquired');
    if (first.status !== 'acquired') return;

    let secondSettled = false;
    const secondPromise = proxyChannelCoordinator.acquireChannelLease({
      channelId: 11,
      accountExtraConfig: JSON.stringify({ credentialMode: 'session' }),
    }).then((result) => {
      secondSettled = true;
      return result;
    });

    await vi.advanceTimersByTimeAsync(180);
    expect(first.lease.isActive()).toBe(true);
    expect(secondSettled).toBe(false);

    first.lease.release();
    await vi.advanceTimersByTimeAsync(0);

    const second = await secondPromise;
    expect(second.status).toBe('acquired');
    if (second.status === 'acquired') {
      second.lease.release();
    }
  });

  it('exposes the set of currently active leased channels', async () => {
    const lease = await proxyChannelCoordinator.acquireChannelLease({
      channelId: 23,
      accountExtraConfig: JSON.stringify({ credentialMode: 'session' }),
    });
    expect(lease.status).toBe('acquired');
    if (lease.status !== 'acquired') return;

    expect([...proxyChannelCoordinator.getActiveChannelSources().keys()]).toEqual([23]);

    lease.lease.release();
    expect([...proxyChannelCoordinator.getActiveChannelSources().keys()]).toEqual([]);
  });

  it('reports active and waiting load for a guarded session channel', async () => {
    const first = await proxyChannelCoordinator.acquireChannelLease({
      channelId: 31,
      accountExtraConfig: JSON.stringify({ credentialMode: 'session' }),
    });
    expect(first.status).toBe('acquired');
    if (first.status !== 'acquired') return;

    const secondPromise = proxyChannelCoordinator.acquireChannelLease({
      channelId: 31,
      accountExtraConfig: JSON.stringify({ credentialMode: 'session' }),
    });
    await vi.advanceTimersByTimeAsync(0);

    expect(proxyChannelCoordinator.getChannelLoadSnapshot({
      channelId: 31,
      accountExtraConfig: JSON.stringify({ credentialMode: 'session' }),
    })).toEqual({
      channelId: 31,
      sessionScoped: true,
      concurrencyLimit: 1,
      activeLeaseCount: 1,
      waitingCount: 1,
      loadRatio: 2,
      saturated: true,
    });

    first.lease.release();
    await vi.advanceTimersByTimeAsync(0);

    const second = await secondPromise;
    expect(second.status).toBe('acquired');
    if (second.status === 'acquired') {
      second.lease.release();
    }
  });

  it('treats structured oauth providers as session-scoped in load snapshots', () => {
    expect(proxyChannelCoordinator.getChannelLoadSnapshot({
      channelId: 41,
      accountExtraConfig: JSON.stringify({ credentialMode: 'session' }),
      accountOauthProvider: 'codex',
    })).toEqual({
      channelId: 41,
      sessionScoped: true,
      concurrencyLimit: 1,
      activeLeaseCount: 0,
      waitingCount: 0,
      loadRatio: 0,
      saturated: false,
    });
  });

  it('limits all channels that belong to the same site', async () => {
    const first = await proxyChannelCoordinator.acquireSiteLease({ siteId: 91, maxConcurrency: 1 });
    expect(first.status).toBe('acquired');
    if (first.status !== 'acquired') return;

    let secondSettled = false;
    const secondPromise = proxyChannelCoordinator.acquireSiteLease({ siteId: 91, maxConcurrency: 1 })
      .then((result) => {
        secondSettled = true;
        return result;
      });
    await vi.advanceTimersByTimeAsync(50);
    expect(secondSettled).toBe(false);

    first.lease.release();
    await vi.advanceTimersByTimeAsync(0);
    const second = await secondPromise;
    expect(second.status).toBe('acquired');
    if (second.status === 'acquired') second.lease.release();
  });

  it('keeps different sites independent and reports site load', async () => {
    const first = await proxyChannelCoordinator.acquireSiteLease({ siteId: 101, maxConcurrency: 1 });
    const other = await proxyChannelCoordinator.acquireSiteLease({ siteId: 102, maxConcurrency: 1 });
    expect(first.status).toBe('acquired');
    expect(other.status).toBe('acquired');
    if (first.status !== 'acquired' || other.status !== 'acquired') return;

    const waiting = proxyChannelCoordinator.acquireSiteLease({ siteId: 101, maxConcurrency: 1 });
    await vi.advanceTimersByTimeAsync(0);
    expect(proxyChannelCoordinator.getSiteLoadSnapshot({ siteId: 101, maxConcurrency: 1 })).toEqual({
      siteId: 101,
      concurrencyLimit: 1,
      activeLeaseCount: 1,
      waitingCount: 1,
      loadRatio: 2,
      saturated: true,
    });
    first.lease.release();
    await vi.advanceTimersByTimeAsync(0);
    const acquired = await waiting;
    expect(acquired.status).toBe('acquired');
    if (acquired.status === 'acquired') acquired.lease.release();
    other.lease.release();
  });

  it('does not gate a site when max concurrency is zero', async () => {
    const first = await proxyChannelCoordinator.acquireSiteLease({ siteId: 111, maxConcurrency: 0 });
    const second = await proxyChannelCoordinator.acquireSiteLease({ siteId: 111, maxConcurrency: 0 });
    expect(first.status).toBe('acquired');
    expect(second.status).toBe('acquired');
  });
});
