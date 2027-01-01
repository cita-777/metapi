import { getCurrentRequestLifecycle, throwIfRequestTerminated } from './logicalRequestLifecycle.js';
import * as routeRefreshWorkflow from '../services/routeRefreshWorkflow.js';
import { proxyChannelCoordinator } from '../services/proxyChannelCoordinator.js';
import { canRetryProxyChannel } from '../services/proxyChannelRetry.js';
import type { DownstreamRoutingPolicy, ProtocolRequestConstraints, ProtocolRouting } from '../services/downstreamPolicyTypes.js';
import { readProtocolRoutingMode } from '../services/channelProtocolSupport.js';
import { tokenRouter, type SelectedChannel } from '../services/tokenRouter.js';

export function withConversationProtocol(
  policy: DownstreamRoutingPolicy,
  protocol: ProtocolRouting['protocol'],
  constraints?: () => ProtocolRequestConstraints,
): DownstreamRoutingPolicy {
  // WebSocket 转入 HTTP 时沿用本轮鉴权上下文，缺省策略也不能在途中重新读取。
  const lifecycle = getCurrentRequestLifecycle();
  if (policy.protocolRouting?.protocol === protocol
    || (lifecycle?.websocketTrace && lifecycle.auth?.policy === policy)) return policy;
  const mode = readProtocolRoutingMode();
  return mode === 'default' ? policy : { ...policy, protocolRouting: { protocol, mode, ...constraints?.() } };
}

export const TESTER_FORCED_CHANNEL_HEADER = 'x-metapi-tester-forced-channel-id';
export const TESTER_REQUEST_HEADER = 'x-metapi-tester-request';

function headerValueEquals(
  headers: Record<string, unknown> | undefined,
  expectedKey: string,
  expectedValue: string,
): boolean {
  if (!headers) return false;
  const normalizedExpectedKey = expectedKey.trim().toLowerCase();
  const normalizedExpectedValue = expectedValue.trim().toLowerCase();
  for (const [rawKey, rawValue] of Object.entries(headers)) {
    if (rawKey.trim().toLowerCase() !== normalizedExpectedKey) continue;
    if (typeof rawValue === 'string' && rawValue.trim().toLowerCase() === normalizedExpectedValue) {
      return true;
    }
  }
  return false;
}

function isLoopbackClientIp(value: string | null | undefined): boolean {
  const trimmed = (value || '').trim();
  if (!trimmed) return false;
  if (trimmed === '::1' || trimmed === '127.0.0.1') return true;
  if (trimmed.startsWith('::ffff:')) {
    return trimmed.slice('::ffff:'.length).trim() === '127.0.0.1';
  }
  return false;
}

export function normalizeForcedChannelId(value: unknown): number | null {
  const numeric = typeof value === 'number'
    ? value
    : typeof value === 'string' && value.trim()
      ? Number(value.trim())
      : NaN;
  if (!Number.isSafeInteger(numeric) || numeric <= 0) return null;
  return numeric;
}

type TesterRequestInput = {
  headers?: Record<string, unknown>;
  originalHeaders?: Record<string, unknown>;
  clientIp?: string | null;
};

function isTrustedTesterRequest(input?: TesterRequestInput): boolean {
  if (!input?.headers || !isLoopbackClientIp(input.clientIp)) return false;
  if (!headerValueEquals(input.headers, TESTER_REQUEST_HEADER, '1')) return false;
  // 同机反向代理的对端也是回环地址。即使转发头被声明为逐跳头，也要按原始请求判断来源。
  return !Object.keys(input.originalHeaders ?? input.headers).some((name) =>
    ['x-forwarded-for', 'x-real-ip', 'forwarded'].includes(name.trim().toLowerCase()),
  );
}

export function getTesterForcedChannelId(input?: TesterRequestInput): number | null {
  if (!isTrustedTesterRequest(input)) return null;
  const headers = input?.headers;
  if (!headers) return null;
  for (const [rawKey, rawValue] of Object.entries(headers)) {
    if (rawKey.trim().toLowerCase() !== TESTER_FORCED_CHANNEL_HEADER) continue;
    return normalizeForcedChannelId(rawValue);
  }
  return null;
}

export function buildForcedChannelUnavailableMessage(forcedChannelId?: number | null, routing?: ProtocolRouting): string {
  const normalizedForcedChannelId = normalizeForcedChannelId(forcedChannelId);
  if (routing?.mode === 'strict') {
    if (normalizedForcedChannelId !== null) {
      return `指定通道 #${normalizedForcedChannelId} 当前不可用或未确认支持 ${routing.protocol} 协议，固定通道模式不会自动切换其他通道`;
    }
    return `No available channels with confirmed support for the ${routing.protocol} protocol`;
  }
  if (normalizedForcedChannelId === null) {
    return 'No available channels for this model';
  }
  return `指定通道 #${normalizedForcedChannelId} 当前不可用，固定通道模式不会自动切换其他通道`;
}

export function canRetryChannelSelection(retryCount: number, forcedChannelId?: number | null): boolean {
  if (normalizeForcedChannelId(forcedChannelId) !== null) return false;
  return canRetryProxyChannel(retryCount);
}

export async function selectProxyChannelForAttempt(input: {
  requestedModel: string;
  downstreamPolicy: DownstreamRoutingPolicy;
  excludeChannelIds: number[];
  retryCount: number;
  stickySessionKey?: string | null;
  forcedChannelId?: number | null;
  refreshOnMiss?: boolean;
}): Promise<{ selected: SelectedChannel | null; stickyPreferredChannelId: number | null }> {
  throwIfRequestTerminated();
  const mode = input.downstreamPolicy.protocolRouting?.mode ?? 'default';
  const canRefresh = mode === 'default' && input.refreshOnMiss !== false;
  const normalizedForcedChannelId = normalizeForcedChannelId(input.forcedChannelId);
  if (normalizedForcedChannelId !== null) {
    if (input.retryCount > 0) return { selected: null, stickyPreferredChannelId: null };
    const forced = await tokenRouter.selectPreferredChannel(
      input.requestedModel,
      normalizedForcedChannelId,
      input.downstreamPolicy,
      input.excludeChannelIds,
      { forced: true },
    );
    throwIfRequestTerminated();
    return { selected: forced, stickyPreferredChannelId: null };
  }

  let selected: SelectedChannel | null = null;
  let refreshedRoutes = false;

  const refreshRoutesForFirstAttempt = async (): Promise<boolean> => {
    if (input.retryCount > 0 || refreshedRoutes) return false;
    refreshedRoutes = true;
    try {
      await routeRefreshWorkflow.refreshModelsAndRebuildRoutes();
      return true;
    } catch (error) {
      console.warn('[proxy/surface] failed to refresh routes after empty selection', error);
      return false;
    }
  };

  let stickyPreferredChannelId: number | null = null;
  if (input.retryCount === 0 && input.stickySessionKey) {
    stickyPreferredChannelId = proxyChannelCoordinator.getStickyChannelId(input.stickySessionKey);
    if (stickyPreferredChannelId && !input.excludeChannelIds.includes(stickyPreferredChannelId)) {
      selected = await tokenRouter.selectPreferredChannel(
        input.requestedModel,
        stickyPreferredChannelId,
        input.downstreamPolicy,
        input.excludeChannelIds,
      );
      if (!selected && canRefresh) {
        const refreshSucceeded = await refreshRoutesForFirstAttempt();
        selected = await tokenRouter.selectPreferredChannel(
          input.requestedModel,
          stickyPreferredChannelId,
          input.downstreamPolicy,
          input.excludeChannelIds,
        );
        if (!selected && refreshSucceeded) {
          proxyChannelCoordinator.clearStickyChannel(input.stickySessionKey, stickyPreferredChannelId);
        }
      }
    }
  }

  if (!selected) {
    selected = input.retryCount === 0
      ? await tokenRouter.selectChannel(input.requestedModel, input.downstreamPolicy)
      : await tokenRouter.selectNextChannel(
        input.requestedModel,
        input.excludeChannelIds,
        input.downstreamPolicy,
      );
  }

  if (!selected && canRefresh && input.retryCount === 0 && !refreshedRoutes) {
    await refreshRoutesForFirstAttempt();
    selected = await tokenRouter.selectChannel(input.requestedModel, input.downstreamPolicy);
  }

  throwIfRequestTerminated();
  return { selected, stickyPreferredChannelId };
}
