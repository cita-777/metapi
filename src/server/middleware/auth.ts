import assert from 'node:assert/strict';
import type { IncomingMessage } from 'node:http';
import type { FastifyRequest, FastifyReply } from 'fastify';
import { config } from '../config.js';
import { authorizeDownstreamToken, consumeManagedKeyRequest, type DownstreamTokenAuthResult } from '../services/downstreamApiKeyService.js';
import type { DownstreamRoutingPolicy } from '../services/downstreamPolicyTypes.js';
import { getCurrentRequestLifecycle, throwIfRequestTerminated } from '../proxy-core/logicalRequestLifecycle.js';
import { createRateLimitReservation } from './requestRateLimit.js';
import { getRequestClientIp, isIpAllowed } from './clientIp.js';

export { extractClientIp, findInvalidIpAllowlistEntries, getRequestClientIp, isIpAllowed } from './clientIp.js';

// 成功鉴权返还额度；失败和正在校验的请求按客户端 IP 共享一分钟预算。
const reserveAdminAuthAttempt = createRateLimitReservation({ bucket: 'admin-auth', max: 60, windowMs: 60_000 });
const reserveProxyAuthAttempt = createRateLimitReservation({ bucket: 'proxy-auth', max: 120, windowMs: 60_000 });
const AUTH_RATE_LIMIT_MESSAGE = 'Too many authentication attempts. Please try again later.';

export interface ProxyAuthContext {
  token: string;
  source: 'managed' | 'global';
  keyId: number | null;
  keyName: string;
  policy: DownstreamRoutingPolicy;
}

export interface ProxyResourceOwner {
  ownerType: 'managed_key' | 'global_proxy_token';
  ownerId: string;
}

const proxyAuthContextByRequest = new WeakMap<FastifyRequest, ProxyAuthContext>();

export async function authMiddleware(request: FastifyRequest, reply: FastifyReply) {
  const clientIp = getRequestClientIp(request);
  const reservation = reserveAdminAuthAttempt(clientIp);
  if (!reservation.allowed) {
    reply.code(429).header('retry-after', String(reservation.retryAfterSec)).send({ error: AUTH_RATE_LIMIT_MESSAGE });
    return;
  }
  if (!isIpAllowed(clientIp, config.adminIpAllowlist)) {
    reply.code(403).send({ error: 'IP not allowed' });
    return;
  }

  const auth = request.headers.authorization;
  if (!auth) {
    reply.code(401).send({ error: 'Missing Authorization header' });
    return;
  }
  const token = auth.replace('Bearer ', '');
  if (token !== config.authToken) {
    reply.code(403).send({ error: 'Invalid token' });
    return;
  }
  reservation.release();
}

type ProxyAuthResult = DownstreamTokenAuthResult
  | { ok: false; statusCode: 429; error: string; retryAfterSec: number };

// HTTP 请求、WebSocket 握手和每轮令牌复验共用同一个失败窗口。
export async function authorizeProxyRequest(
  request: FastifyRequest | IncomingMessage,
  token: string,
): Promise<ProxyAuthResult> {
  const reservation = reserveProxyAuthAttempt(getRequestClientIp(request));
  if (!reservation.allowed) {
    return { ok: false, statusCode: 429, error: AUTH_RATE_LIMIT_MESSAGE, retryAfterSec: reservation.retryAfterSec };
  }
  if (!token) {
    return { ok: false, statusCode: 401, reason: 'missing', error: 'Missing Authorization, x-api-key, x-goog-api-key, or key query parameter' };
  }
  try {
    const result = await authorizeDownstreamToken(token);
    if (result.ok) reservation.release();
    return result;
  } catch (error) {
    // 数据库等基础设施故障不计入凭据失败。
    reservation.release();
    throw error;
  }
}

export async function proxyAuthMiddleware(request: FastifyRequest, reply: FastifyReply) {
  const auth = typeof request.headers.authorization === 'string'
    ? request.headers.authorization
    : '';
  const apiKeyHeader = typeof request.headers['x-api-key'] === 'string'
    ? request.headers['x-api-key']
    : '';
  const googApiKeyHeader = typeof request.headers['x-goog-api-key'] === 'string'
    ? request.headers['x-goog-api-key']
    : '';
  const queryKey = (
    request.query
    && typeof request.query === 'object'
    && typeof (request.query as Record<string, unknown>).key === 'string'
  )
    ? String((request.query as Record<string, unknown>).key).trim()
    : '';
  const token = auth
    ? auth.replace(/^Bearer\s+/i, '').trim()
    : (apiKeyHeader.trim() || googApiKeyHeader.trim() || queryKey);

  // 同一逻辑请求的内部转发已经鉴权，不按回环地址再次计费或限流。
  const lifecycle = getCurrentRequestLifecycle();
  const inheritedAuth = lifecycle?.active ? lifecycle.auth : undefined;
  if (token && inheritedAuth?.token === token) {
    throwIfRequestTerminated();
    proxyAuthContextByRequest.set(request, inheritedAuth);
    return;
  }
  const authResult = await authorizeProxyRequest(request, token);
  if (!authResult.ok) {
    if ('retryAfterSec' in authResult) reply.header('retry-after', String(authResult.retryAfterSec));
    reply.code(authResult.statusCode).send({ error: authResult.error });
    return;
  }

  if (authResult.source === 'managed') {
    assert(authResult.key);
    await consumeManagedKeyRequest(authResult.key.id);
  }

  proxyAuthContextByRequest.set(request, {
    token: authResult.token,
    source: authResult.source,
    keyId: authResult.key?.id ?? null,
    keyName: authResult.key?.name || 'global',
    policy: authResult.policy,
  });
}

export function getProxyAuthContext(request: FastifyRequest): ProxyAuthContext | null {
  return proxyAuthContextByRequest.get(request) || null;
}

export function getProxyResourceOwner(request: FastifyRequest): ProxyResourceOwner | null {
  const auth = getProxyAuthContext(request);
  if (!auth) return null;

  if (auth.source === 'managed') {
    assert(auth.keyId !== null);
    return {
      ownerType: 'managed_key',
      ownerId: String(auth.keyId),
    };
  }

  return {
    ownerType: 'global_proxy_token',
    ownerId: 'global',
  };
}
