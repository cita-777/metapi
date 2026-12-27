import assert from 'node:assert/strict';
import type { IncomingMessage } from 'node:http';
import type { FastifyRequest, FastifyReply } from 'fastify';
import { config } from '../config.js';
import { extractBearerToken } from '../shared/headers.js';
import { authorizeDownstreamToken, consumeManagedKeyRequest, type DownstreamTokenAuthResult } from '../services/downstreamApiKeyService.js';
import type { DownstreamRoutingPolicy } from '../services/downstreamPolicyTypes.js';
import { getCurrentRequestLifecycle, throwIfRequestTerminated } from '../proxy-core/logicalRequestLifecycle.js';
import { createRateLimitCheck } from './requestRateLimit.js';
import { getRequestClientIp, isIpAllowed } from './clientIp.js';

export { extractClientIp, findInvalidIpAllowlistEntries, getRequestClientIp, isIpAllowed } from './clientIp.js';

const checkAdminFailures = createRateLimitCheck({ bucket: 'admin-auth', max: 60, windowMs: 60_000 });
const checkProxyFailures = createRateLimitCheck({ bucket: 'proxy-auth', max: 120, windowMs: 60_000 });
const ADMIN_AUTH_RATE_LIMIT_MESSAGE = '验证尝试次数过多，请稍后再试';
const PROXY_AUTH_RATE_LIMIT_MESSAGE = 'Too many authentication attempts. Please try again later.';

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
  if (!isIpAllowed(clientIp, config.adminIpAllowlist)) {
    reply.code(403).send({ error: 'IP not allowed' });
    return;
  }

  const token = extractBearerToken(request.headers.authorization);
  if (!token) {
    reply.code(401).send({ error: '缺少管理员授权令牌' });
    return;
  }
  const limit = checkAdminFailures(clientIp);
  if (!limit.allowed) {
    reply.code(429).header('retry-after', String(limit.retryAfterSec)).send({ error: ADMIN_AUTH_RATE_LIMIT_MESSAGE });
    return;
  }
  if (token !== config.authToken) {
    limit.record();
    reply.code(403).send({ error: 'Invalid token' });
    return;
  }
}

type ProxyAuthResult = DownstreamTokenAuthResult
  | { ok: false; statusCode: 429; error: string; retryAfterSec: number };

// HTTP 请求、WebSocket 握手和每轮令牌复验共用同一个失败窗口。
export async function authorizeProxyRequest(
  request: FastifyRequest | IncomingMessage,
  token: string,
): Promise<ProxyAuthResult> {
  if (!token.trim()) {
    return { ok: false, statusCode: 401, reason: 'missing', error: 'Missing Authorization, x-api-key, x-goog-api-key, or key query parameter' };
  }
  const limit = checkProxyFailures(getRequestClientIp(request));
  if (!limit.allowed) {
    return { ok: false, statusCode: 429, error: PROXY_AUTH_RATE_LIMIT_MESSAGE, retryAfterSec: limit.retryAfterSec };
  }
  const result = await authorizeDownstreamToken(token);
  if (!result.ok && result.reason === 'invalid') limit.record();
  return result;
}

export async function proxyAuthMiddleware(
  request: FastifyRequest,
  reply: FastifyReply,
  options: { deferRequestCount?: boolean } = {},
) {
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
  const token = extractBearerToken(request.headers.authorization)
    ?? (apiKeyHeader.trim() || googApiKeyHeader.trim() || queryKey);

  await applyProxyAuthorization(request, reply, token, options);
}

async function applyProxyAuthorization(
  request: FastifyRequest,
  reply: FastifyReply,
  token: string,
  options: { deferRequestCount?: boolean; initial?: ProxyAuthContext | null },
) {
  const { initial } = options;
  // 同一逻辑请求的内部转发已经鉴权，不按回环地址再次计费或限流。
  const lifecycle = getCurrentRequestLifecycle();
  const inheritedAuth = lifecycle?.active ? lifecycle.auth : undefined;
  if (token && inheritedAuth?.token === token && (!initial || initial === inheritedAuth)) {
    throwIfRequestTerminated();
    proxyAuthContextByRequest.set(request, inheritedAuth);
    return;
  }
  const authResult = await authorizeProxyRequest(request, token);
  if (initial && (reply.sent || request.raw.aborted || reply.raw.destroyed)) return;
  if (!authResult.ok) {
    if ('retryAfterSec' in authResult) reply.header('retry-after', String(authResult.retryAfterSec));
    reply.code(authResult.statusCode).send({ error: authResult.error });
    return;
  }

  const keyId = authResult.key?.id ?? null;
  if (initial && (initial.source !== authResult.source || initial.keyId !== keyId)) {
    reply.code(401).send({ error: 'Invalid API key' });
    return;
  }

  if (authResult.source === 'managed' && !options.deferRequestCount) {
    assert(authResult.key);
    await consumeManagedKeyRequest(authResult.key.id);
  }

  proxyAuthContextByRequest.set(request, {
    token: authResult.token,
    source: authResult.source,
    keyId,
    keyName: authResult.key?.name || 'global',
    policy: authResult.policy,
  });
}

export async function consumeDeferredProxyRequest(request: FastifyRequest, reply: FastifyReply) {
  // 令牌值可能在上传期间换绑。复查首次身份，通过后使用最新策略并计次。
  const initial = getProxyAuthContext(request);
  await applyProxyAuthorization(request, reply, initial?.token ?? '', { initial });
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
