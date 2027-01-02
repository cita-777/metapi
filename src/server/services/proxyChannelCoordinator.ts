import type { ProxySourceSnapshot } from './proxySourceSnapshot.js';
import { config } from '../config.js';
import { combineRequestSignal } from '../proxy-core/logicalRequestLifecycle.js';
import {
  getCredentialModeFromExtraConfig,
  hasOauthProvider,
} from './accountExtraConfig.js';

type StickyEntry = {
  channelId: number;
  expiresAtMs: number;
};

type LeaseWaiter<Result> = {
  signal: AbortSignal | undefined;
  grant: (acquire: () => Result) => void;
};

type ChannelLeaseOwner = { source: ProxySourceSnapshot | undefined };

type ChannelRuntimeState = {
  activeLeases: Set<ChannelLeaseOwner>;
  queue: Set<LeaseWaiter<AcquireProxyChannelLeaseResult> & ChannelLeaseOwner>;
};

type SiteRuntimeState = {
  activeLeaseIds: Set<number>;
  queue: Set<LeaseWaiter<AcquireProxySiteLeaseResult> & { maxConcurrency: number }>;
};

export type ProxyChannelLoadSnapshot = {
  channelId: number;
  sessionScoped: boolean;
  concurrencyLimit: number;
  activeLeaseCount: number;
  waitingCount: number;
  loadRatio: number;
  saturated: boolean;
};

type ProxyChannelLease = {
  channelId: number;
  isActive(): boolean;
  release(): void;
  touch(): void;
};

type AcquireProxyChannelLeaseResult =
  | { status: 'acquired'; lease: ProxyChannelLease }
  | { status: 'timeout'; waitMs: number; scope?: 'channel' };

export type ProxySiteLease = {
  siteId: number;
  isActive(): boolean;
  release(): void;
  touch(): void;
  /** 流式响应交接后停止后台续租，只允许真实读取进度续租。 */
  pauseKeepalive(): void;
};

type AcquireProxySiteLeaseResult =
  | { status: 'acquired'; lease: ProxySiteLease }
  | { status: 'timeout'; waitMs: number; scope: 'site' };

const stickySessionBindings = new Map<string, StickyEntry>();
// 删除或重绑后这个下界可能偏早，最多让下一次检查提前。
let nextStickyExpiryMs = Infinity;
let lastOrderedExpiryMs: number | undefined = -Infinity;
const channelRuntimeStates = new Map<number, ChannelRuntimeState>();
const siteRuntimeStates = new Map<number, SiteRuntimeState>();
let nextLeaseId = 1;
type SessionScopedChannelInput =
  | string
  | null
  | undefined
  | {
    extraConfig?: string | null;
    oauthProvider?: string | null;
  };

function trackStickyExpiry(expiresAtMs: number): void {
  nextStickyExpiryMs = Math.min(nextStickyExpiryMs, expiresAtMs);
  if (lastOrderedExpiryMs !== undefined) {
    lastOrderedExpiryMs = expiresAtMs >= lastOrderedExpiryMs ? expiresAtMs : undefined;
  }
}

function cleanupExpiredStickyBindings(nowMs = Date.now()): void {
  if (nowMs < nextStickyExpiryMs) return;
  // 通常按写入顺序过期。时钟回拨或缩短 TTL 导致乱序时，扫完剩余绑定并重新判断顺序。
  const ordered = lastOrderedExpiryMs !== undefined;
  nextStickyExpiryMs = Infinity;
  if (!ordered) lastOrderedExpiryMs = -Infinity;
  for (const [key, { expiresAtMs }] of stickySessionBindings) {
    if (expiresAtMs <= nowMs) {
      stickySessionBindings.delete(key);
    } else if (ordered) {
      nextStickyExpiryMs = expiresAtMs;
      break;
    } else {
      trackStickyExpiry(expiresAtMs);
    }
  }
}

function getSessionScopedExtraConfig(input?: SessionScopedChannelInput): string | null | undefined {
  if (typeof input === 'string' || input == null) return input;
  return input.extraConfig;
}

function isSessionScopedChannel(input?: SessionScopedChannelInput): boolean {
  return getCredentialModeFromExtraConfig(getSessionScopedExtraConfig(input)) === 'session'
    || hasOauthProvider(input);
}

function getStickySessionTtlMs(): number {
  return Math.max(30_000, Math.trunc(config.proxyStickySessionTtlMs));
}

function getChannelLeaseTtlMs(): number {
  return Math.max(5_000, Math.trunc(config.proxySessionChannelLeaseTtlMs));
}

function getChannelLeaseKeepaliveMs(): number {
  return Math.max(1_000, Math.trunc(config.proxySessionChannelLeaseKeepaliveMs));
}

function getChannelQueueWaitMs(): number {
  return Math.max(0, Math.trunc(config.proxySessionChannelQueueWaitMs));
}

function getChannelConcurrencyLimit(input?: SessionScopedChannelInput): number {
  if (!isSessionScopedChannel(input)) return 0;
  return Math.max(0, Math.trunc(config.proxySessionChannelConcurrencyLimit));
}

function normalizeSiteConcurrencyLimit(value: number | null | undefined): number {
  return value != null && Number.isFinite(value) && value > 0 ? Math.trunc(value) : 0;
}

function getOrCreateChannelRuntimeState(channelId: number): ChannelRuntimeState {
  let state = channelRuntimeStates.get(channelId);
  if (!state) {
    state = {
      activeLeases: new Set(),
      queue: new Set(),
    };
    channelRuntimeStates.set(channelId, state);
  }
  return state;
}

function maybeDeleteChannelRuntimeState(channelId: number): void {
  const state = channelRuntimeStates.get(channelId);
  if (!state) return;
  if (state.activeLeases.size <= 0 && state.queue.size === 0) {
    channelRuntimeStates.delete(channelId);
  }
}

function getOrCreateSiteRuntimeState(siteId: number): SiteRuntimeState {
  let state = siteRuntimeStates.get(siteId);
  if (!state) {
    state = { activeLeaseIds: new Set<number>(), queue: new Set() };
    siteRuntimeStates.set(siteId, state);
  }
  return state;
}

function maybeDeleteSiteRuntimeState(siteId: number): void {
  const state = siteRuntimeStates.get(siteId);
  if (!state) return;
  if (state.activeLeaseIds.size <= 0 && state.queue.size === 0) {
    siteRuntimeStates.delete(siteId);
  }
}

function waitForLease<Result, Options extends { signal: AbortSignal | undefined }>(
  queue: Set<LeaseWaiter<Result> & Options>,
  options: Options,
  timeout: Result & { status: 'timeout'; waitMs: number },
  onCancel: () => void,
): Promise<Result> {
  const { signal } = options;
  return new Promise<Result>((resolve, reject) => {
    const remove = () => {
      if (!queue.delete(waiter)) return false;
      clearTimeout(timer);
      signal?.removeEventListener('abort', cancel);
      return true;
    };
    const cancel = () => {
      if (!remove()) return;
      onCancel();
      if (signal?.aborted) reject(signal.reason);
      else resolve(timeout);
    };
    const waiter = {
      ...options,
      grant(acquire: () => Result) {
        if (remove()) resolve(acquire());
      },
    };
    const timer = setTimeout(cancel, timeout.waitMs);
    timer.unref();
    queue.add(waiter);
    if (signal?.aborted) cancel();
    else signal?.addEventListener('abort', cancel, { once: true });
  });
}

function createNoopLease(channelId: number): ProxyChannelLease {
  return {
    channelId,
    isActive: () => false,
    release: () => {},
    touch: () => {},
  };
}

class ProxyChannelCoordinator {
  buildStickySessionKey(input: {
    clientKind?: string | null;
    sessionId?: string | null;
    requestedModel: string;
    downstreamPath: string;
    downstreamApiKeyId?: number | null;
  }): string | null {
    if (!config.proxyStickySessionEnabled) return null;
    const sessionId = input.sessionId?.trim();
    if (!sessionId) return null;
    const requestedModel = input.requestedModel.trim().toLowerCase();
    if (!requestedModel) return null;
    const downstreamPath = input.downstreamPath.trim().toLowerCase() || 'unknown';
    const clientKind = input.clientKind?.trim().toLowerCase() || 'generic';
    const owner = typeof input.downstreamApiKeyId === 'number' && Number.isFinite(input.downstreamApiKeyId)
      ? `key:${Math.trunc(input.downstreamApiKeyId)}`
      : 'key:anonymous';
    return [owner, clientKind, downstreamPath, requestedModel, sessionId].join('|');
  }

  getStickyChannelId(stickySessionKey?: string | null, nowMs = Date.now()): number | null {
    cleanupExpiredStickyBindings(nowMs);
    const normalizedKey = stickySessionKey?.trim();
    if (!normalizedKey) return null;
    return stickySessionBindings.get(normalizedKey)?.channelId ?? null;
  }

  bindStickyChannel(stickySessionKey: string | null | undefined, channelId: number): void {
    if (!config.proxyStickySessionEnabled) return;
    const normalizedKey = stickySessionKey?.trim();
    if (!normalizedKey || !Number.isFinite(channelId) || channelId <= 0) return;
    cleanupExpiredStickyBindings();
    const expiresAtMs = Date.now() + getStickySessionTtlMs();
    stickySessionBindings.delete(normalizedKey);
    stickySessionBindings.set(normalizedKey, { channelId: Math.trunc(channelId), expiresAtMs });
    trackStickyExpiry(expiresAtMs);
  }

  clearStickyChannel(stickySessionKey?: string | null, channelId?: number | null): void {
    const normalizedKey = stickySessionKey?.trim();
    if (!normalizedKey) return;
    const existing = stickySessionBindings.get(normalizedKey);
    if (!existing) return;
    if (typeof channelId === 'number' && Number.isFinite(channelId) && existing.channelId !== Math.trunc(channelId)) {
      return;
    }
    stickySessionBindings.delete(normalizedKey);
  }

  // 每条通道每轮最多探测一次，取最早仍在用的租约。不保存凭据。
  getActiveChannelSources(): Map<number, ProxySourceSnapshot | undefined> {
    const result = new Map<number, ProxySourceSnapshot | undefined>();
    for (const [channelId, state] of channelRuntimeStates) {
      const lease = state.activeLeases.values().next().value;
      if (lease) result.set(channelId, lease.source);
    }
    return result;
  }

  getChannelLoadSnapshot(input: {
    channelId: number;
    accountExtraConfig?: string | null;
    accountOauthProvider?: string | null;
  }): ProxyChannelLoadSnapshot {
    const channelId = Math.trunc(input.channelId);
    const sessionScoped = isSessionScopedChannel({
      extraConfig: input.accountExtraConfig,
      oauthProvider: input.accountOauthProvider,
    });
    const concurrencyLimit = getChannelConcurrencyLimit({
      extraConfig: input.accountExtraConfig,
      oauthProvider: input.accountOauthProvider,
    });
    const state = channelId > 0 ? channelRuntimeStates.get(channelId) : null;
    const activeLeaseCount = state?.activeLeases.size ?? 0;
    const waitingCount = state?.queue.size ?? 0;
    const denominator = concurrencyLimit > 0 ? concurrencyLimit : 1;
    return {
      channelId,
      sessionScoped,
      concurrencyLimit,
      activeLeaseCount,
      waitingCount,
      loadRatio: (activeLeaseCount + waitingCount) / denominator,
      saturated: concurrencyLimit > 0 && activeLeaseCount >= concurrencyLimit,
    };
  }

  getChannelLoadSnapshots(input: Array<{
    channelId: number;
    accountExtraConfig?: string | null;
    accountOauthProvider?: string | null;
  }>): Map<number, ProxyChannelLoadSnapshot> {
    const snapshots = new Map<number, ProxyChannelLoadSnapshot>();
    for (const item of input) {
      const snapshot = this.getChannelLoadSnapshot(item);
      snapshots.set(snapshot.channelId, snapshot);
    }
    return snapshots;
  }

  async acquireChannelLease(input: {
    source?: ProxySourceSnapshot;
    channelId: number;
    accountExtraConfig?: string | null;
    accountOauthProvider?: string | null;
  }): Promise<AcquireProxyChannelLeaseResult> {
    const signal = combineRequestSignal();
    const channelId = Math.trunc(input.channelId);
    if (channelId <= 0) {
      return {
        status: 'acquired',
        lease: createNoopLease(0),
      };
    }

    const concurrencyLimit = getChannelConcurrencyLimit({
      extraConfig: input.accountExtraConfig,
      oauthProvider: input.accountOauthProvider,
    });
    if (concurrencyLimit <= 0) {
      return {
        status: 'acquired',
        lease: createNoopLease(channelId),
      };
    }

    const state = getOrCreateChannelRuntimeState(channelId);
    if (state.activeLeases.size < concurrencyLimit) {
      return {
        status: 'acquired',
        lease: this.createTrackedLease(channelId, state, input.source),
      };
    }

    const timeout: AcquireProxyChannelLeaseResult = { status: 'timeout', waitMs: getChannelQueueWaitMs() };
    if (timeout.waitMs <= 0) return timeout;
    return await waitForLease(
      state.queue,
      { signal, source: input.source },
      timeout,
      () => maybeDeleteChannelRuntimeState(channelId),
    );
  }

  /**
   * 获取站点级租约，保证同一个站点的所有账号和通道共享并发上限。
   */
  async acquireSiteLease(input: {
    siteId: number;
    maxConcurrency?: number | null;
  }): Promise<AcquireProxySiteLeaseResult> {
    const signal = combineRequestSignal();
    const siteId = Math.trunc(input.siteId);
    const concurrencyLimit = normalizeSiteConcurrencyLimit(input.maxConcurrency);
    if (siteId <= 0 || concurrencyLimit <= 0) {
      return {
        status: 'acquired',
        lease: this.createNoopSiteLease(siteId),
      };
    }

    const state = getOrCreateSiteRuntimeState(siteId);
    if (state.activeLeaseIds.size < concurrencyLimit) {
      return {
        status: 'acquired',
        lease: this.createTrackedSiteLease(siteId, state),
      };
    }

    const timeout: AcquireProxySiteLeaseResult = { status: 'timeout', waitMs: getChannelQueueWaitMs(), scope: 'site' };
    if (timeout.waitMs <= 0) return timeout;
    return await waitForLease(
      state.queue,
      { signal, maxConcurrency: concurrencyLimit },
      timeout,
      () => maybeDeleteSiteRuntimeState(siteId),
    );
  }

  getSiteLoadSnapshot(input: { siteId: number; maxConcurrency?: number | null }) {
    const siteId = Math.trunc(input.siteId);
    const concurrencyLimit = normalizeSiteConcurrencyLimit(input.maxConcurrency);
    const state = siteRuntimeStates.get(siteId);
    const activeLeaseCount = state?.activeLeaseIds.size ?? 0;
    const waitingCount = state?.queue.size ?? 0;
    const denominator = concurrencyLimit > 0 ? concurrencyLimit : 1;
    return {
      siteId,
      concurrencyLimit,
      activeLeaseCount,
      waitingCount,
      loadRatio: (activeLeaseCount + waitingCount) / denominator,
      saturated: concurrencyLimit > 0 && activeLeaseCount >= concurrencyLimit,
    };
  }

  private createTrackedLease(channelId: number, state: ChannelRuntimeState, source?: ProxySourceSnapshot): ProxyChannelLease {
    const lease = { source };
    state.activeLeases.add(lease);

    let released = false;
    let expiryTimer: ReturnType<typeof setTimeout> | null = null;
    let keepaliveTimer: ReturnType<typeof setInterval> | null = null;

    const release = () => {
      if (released) return;
      released = true;
      if (expiryTimer) clearTimeout(expiryTimer);
      if (keepaliveTimer) clearInterval(keepaliveTimer);
      state.activeLeases.delete(lease);
      this.drainQueue(channelId);
      maybeDeleteChannelRuntimeState(channelId);
    };

    const touch = () => {
      if (released) return;
      if (expiryTimer) clearTimeout(expiryTimer);
      expiryTimer = setTimeout(() => {
        release();
      }, getChannelLeaseTtlMs());
      expiryTimer.unref();
    };

    touch();

    keepaliveTimer = setInterval(touch, getChannelLeaseKeepaliveMs());
    keepaliveTimer.unref();

    return {
      channelId,
      isActive: () => !released,
      release,
      touch,
    };
  }

  private createNoopSiteLease(siteId: number): ProxySiteLease {
    return {
      siteId,
      isActive: () => false,
      release: () => {},
      touch: () => {},
      pauseKeepalive: () => {},
    };
  }

  private createTrackedSiteLease(siteId: number, state: SiteRuntimeState): ProxySiteLease {
    const leaseId = nextLeaseId++;
    state.activeLeaseIds.add(leaseId);
    let released = false;
    let expiryTimer: ReturnType<typeof setTimeout> | null = null;
    let keepaliveTimer: ReturnType<typeof setInterval> | null = null;

    const release = () => {
      if (released) return;
      released = true;
      if (expiryTimer) clearTimeout(expiryTimer);
      if (keepaliveTimer) clearInterval(keepaliveTimer);
      state.activeLeaseIds.delete(leaseId);
      this.drainSiteQueue(siteId, state);
      maybeDeleteSiteRuntimeState(siteId);
    };
    const touch = () => {
      if (released) return;
      if (expiryTimer) clearTimeout(expiryTimer);
      expiryTimer = setTimeout(release, getChannelLeaseTtlMs());
      expiryTimer.unref();
    };
    const pauseKeepalive = () => {
      if (keepaliveTimer) {
        clearInterval(keepaliveTimer);
        keepaliveTimer = null;
      }
    };
    touch();
    keepaliveTimer = setInterval(touch, getChannelLeaseKeepaliveMs());
    keepaliveTimer.unref();

    return { siteId, isActive: () => !released, release, touch, pauseKeepalive };
  }

  private drainQueue(channelId: number): void {
    const state = channelRuntimeStates.get(channelId);
    if (!state) return;
    const concurrencyLimit = Math.max(0, Math.trunc(config.proxySessionChannelConcurrencyLimit));
    for (const waiter of state.queue) {
      if (state.activeLeases.size >= concurrencyLimit) break;
      // 更早注册的 abort 监听器可能同步释放租约，当前等待者的监听器还没来得及出队。
      if (waiter.signal?.aborted) continue;
      waiter.grant(() => ({
        status: 'acquired',
        lease: this.createTrackedLease(channelId, state, waiter.source),
      }));
    }
  }

  private drainSiteQueue(siteId: number, state: SiteRuntimeState): void {
    for (const waiter of state.queue) {
      if (waiter.signal?.aborted) continue;
      if (state.activeLeaseIds.size >= waiter.maxConcurrency) return;
      waiter.grant(() => ({ status: 'acquired', lease: this.createTrackedSiteLease(siteId, state) }));
      return;
    }
  }
}

export function resetProxyChannelCoordinatorState(): void {
  stickySessionBindings.clear();
  nextStickyExpiryMs = Infinity;
  lastOrderedExpiryMs = -Infinity;
  channelRuntimeStates.clear();
  siteRuntimeStates.clear();
  nextLeaseId = 1;
}

export const proxyChannelCoordinator = new ProxyChannelCoordinator();
