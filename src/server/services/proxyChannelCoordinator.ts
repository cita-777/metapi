import assert from 'node:assert/strict';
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

type ChannelWaiter = {
  cancelled: boolean;
  resolve: (result: AcquireProxyChannelLeaseResult) => void;
  timer: ReturnType<typeof setTimeout> | null;
};

type ChannelRuntimeState = {
  activeLeaseIds: Set<number>;
  queue: ChannelWaiter[];
};

type SiteWaiter = {
  cancelled: boolean;
  maxConcurrency: number;
  resolve: (result: AcquireProxySiteLeaseResult) => void;
  timer: ReturnType<typeof setTimeout> | null;
};

type SiteRuntimeState = {
  activeLeaseIds: Set<number>;
  queue: SiteWaiter[];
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
      activeLeaseIds: new Set<number>(),
      queue: [],
    };
    channelRuntimeStates.set(channelId, state);
  }
  return state;
}

function pruneCancelledWaiters(state: ChannelRuntimeState): void {
  if (state.queue.length <= 0) return;
  state.queue = state.queue.filter((waiter) => !waiter.cancelled);
}

function maybeDeleteChannelRuntimeState(channelId: number): void {
  const state = channelRuntimeStates.get(channelId);
  if (!state) return;
  pruneCancelledWaiters(state);
  if (state.activeLeaseIds.size <= 0 && state.queue.length === 0) {
    channelRuntimeStates.delete(channelId);
  }
}

function getOrCreateSiteRuntimeState(siteId: number): SiteRuntimeState {
  let state = siteRuntimeStates.get(siteId);
  if (!state) {
    state = { activeLeaseIds: new Set<number>(), queue: [] };
    siteRuntimeStates.set(siteId, state);
  }
  return state;
}

function pruneCancelledSiteWaiters(state: SiteRuntimeState): void {
  if (state.queue.length <= 0) return;
  state.queue = state.queue.filter((waiter) => !waiter.cancelled);
}

function maybeDeleteSiteRuntimeState(siteId: number): void {
  const state = siteRuntimeStates.get(siteId);
  if (!state) return;
  pruneCancelledSiteWaiters(state);
  if (state.activeLeaseIds.size <= 0 && state.queue.length === 0) {
    siteRuntimeStates.delete(siteId);
  }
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

  getActiveChannelIds(): number[] {
    const ids: number[] = [];
    for (const [channelId, state] of channelRuntimeStates.entries()) {
      pruneCancelledWaiters(state);
      if (state.activeLeaseIds.size > 0) {
        ids.push(channelId);
      }
    }
    return ids;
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
    if (state) {
      pruneCancelledWaiters(state);
    }
    const activeLeaseCount = state?.activeLeaseIds.size ?? 0;
    const waitingCount = state?.queue.length ?? 0;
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
    pruneCancelledWaiters(state);
    if (state.activeLeaseIds.size < concurrencyLimit) {
      return {
        status: 'acquired',
        lease: this.createTrackedLease(channelId, state),
      };
    }

    const waitMs = getChannelQueueWaitMs();
    if (waitMs <= 0) {
      return {
        status: 'timeout',
        waitMs: 0,
      };
    }

    return await new Promise<AcquireProxyChannelLeaseResult>((resolve, reject) => {
      const onAbort = () => {
        waiter.cancelled = true;
        if (waiter.timer) clearTimeout(waiter.timer);
        waiter.timer = null;
        pruneCancelledWaiters(state);
        maybeDeleteChannelRuntimeState(channelId);
        reject(signal?.reason);
      };
      const waiter: ChannelWaiter = {
        cancelled: false,
        resolve: (result) => {
          signal?.removeEventListener('abort', onAbort);
          resolve(result);
        },
        timer: null,
      };
      waiter.timer = setTimeout(() => {
        waiter.cancelled = true;
        waiter.timer = null;
        pruneCancelledWaiters(state);
        maybeDeleteChannelRuntimeState(channelId);
        waiter.resolve({
          status: 'timeout',
          waitMs,
        });
      }, waitMs);
      waiter.timer.unref();
      state.queue.push(waiter);
      signal?.addEventListener('abort', onAbort, { once: true });
    });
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
    pruneCancelledSiteWaiters(state);
    if (state.activeLeaseIds.size < concurrencyLimit) {
      return {
        status: 'acquired',
        lease: this.createTrackedSiteLease(siteId, state),
      };
    }

    const waitMs = getChannelQueueWaitMs();
    if (waitMs <= 0) {
      return { status: 'timeout', waitMs: 0, scope: 'site' };
    }

    return await new Promise<AcquireProxySiteLeaseResult>((resolve, reject) => {
      const onAbort = () => {
        waiter.cancelled = true;
        if (waiter.timer) clearTimeout(waiter.timer);
        waiter.timer = null;
        pruneCancelledSiteWaiters(state);
        maybeDeleteSiteRuntimeState(siteId);
        reject(signal?.reason);
      };
      const waiter: SiteWaiter = {
        cancelled: false,
        maxConcurrency: concurrencyLimit,
        resolve: (result) => {
          signal?.removeEventListener('abort', onAbort);
          resolve(result);
        },
        timer: null,
      };
      waiter.timer = setTimeout(() => {
        waiter.cancelled = true;
        waiter.timer = null;
        pruneCancelledSiteWaiters(state);
        maybeDeleteSiteRuntimeState(siteId);
        waiter.resolve({ status: 'timeout', waitMs, scope: 'site' });
      }, waitMs);
      waiter.timer.unref();
      state.queue.push(waiter);
      signal?.addEventListener('abort', onAbort, { once: true });
    });
  }

  getSiteLoadSnapshot(input: { siteId: number; maxConcurrency?: number | null }) {
    const siteId = Math.trunc(input.siteId);
    const concurrencyLimit = normalizeSiteConcurrencyLimit(input.maxConcurrency);
    const state = siteRuntimeStates.get(siteId);
    if (state) pruneCancelledSiteWaiters(state);
    const activeLeaseCount = state?.activeLeaseIds.size ?? 0;
    const waitingCount = state?.queue.length ?? 0;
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

  private createTrackedLease(channelId: number, state: ChannelRuntimeState): ProxyChannelLease {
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
    pruneCancelledWaiters(state);
    const concurrencyLimit = Math.max(0, Math.trunc(config.proxySessionChannelConcurrencyLimit));
    while (state.activeLeaseIds.size < concurrencyLimit && state.queue.length > 0) {
      const waiter = state.queue.shift();
      assert(waiter);
      if (waiter.timer) clearTimeout(waiter.timer);
      waiter.timer = null;
      waiter.resolve({
        status: 'acquired',
        lease: this.createTrackedLease(channelId, state),
      });
    }
  }

  private drainSiteQueue(siteId: number, state: SiteRuntimeState): void {
    pruneCancelledSiteWaiters(state);
    const waiter = state.queue.at(0);
    if (!waiter || state.activeLeaseIds.size >= waiter.maxConcurrency) return;
    state.queue.shift();
    if (waiter.timer) clearTimeout(waiter.timer);
    waiter.timer = null;
    waiter.resolve({ status: 'acquired', lease: this.createTrackedSiteLease(siteId, state) });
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
