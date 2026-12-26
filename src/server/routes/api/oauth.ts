import { renderOauthCallbackPage } from '../../services/oauth/callbackPage.js';
import { parseIntegerIdOrNull } from '../../shared/numbers.js';
import { AccountUpdateConflictError } from '../../services/accountIdentityTransaction.js';
import { ResourceIdentityError } from '../../services/accountIdentityService.js';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { RateLimiterMemory, RateLimiterRes } from 'rate-limiter-flexible';
import { createRateLimitGuard, rateLimitClientKey } from '../../middleware/requestRateLimit.js';
import { getRequestClientIp } from '../../middleware/clientIp.js';
import {
  getOauthProviderDefaults,
  commitOauthIdentityChange,
  deleteOauthConnection,
  importOauthConnectionsFromNativeJson,
  getOauthSessionStatus,
  handleOauthCallback,
  listOauthConnections,
  listOauthProviders,
  OauthImportValidationError,
  refreshOauthConnectionQuotaBatch,
  refreshOauthConnectionQuota,
  startOauthProviderFlow,
  startOauthRebindFlow,
  submitOauthManualCallback,
  updateOauthConnectionProxySettings,
} from '../../services/oauth/service.js';
import {
  createOauthRouteUnit,
  deleteOauthRouteUnit,
  updateOauthRouteUnit,
} from '../../services/oauth/routeUnitService.js';
import { parseSiteProxyUrlInput } from '../../services/siteProxy.js';
import {
  parseOauthConnectionRebindPayload,
  parseOauthConnectionProxyUpdatePayload,
  parseOauthImportPayload,
  parseOauthManualCallbackPayload,
  parseOauthQuotaBatchRefreshPayload,
  parseOauthRouteUnitCreatePayload,
  parseOauthRouteUnitUpdatePayload,
  parseOauthStartPayload,
} from '../../contracts/supportRoutePayloads.js';

const limitOauthProviderRead = createRateLimitGuard({
  bucket: 'oauth-provider-read',
  max: 60,
  windowMs: 60_000,
});

const limitOauthStart = createRateLimitGuard({
  bucket: 'oauth-start',
  max: 20,
  windowMs: 60_000,
});

const limitOauthSessionRead = createRateLimitGuard({
  bucket: 'oauth-session-read',
  max: 120,
  windowMs: 60_000,
});

const limitOauthSessionMutate = createRateLimitGuard({
  bucket: 'oauth-session-mutate',
  max: 30,
  windowMs: 60_000,
});

const limitOauthConnectionRead = createRateLimitGuard({
  bucket: 'oauth-connection-read',
  max: 60,
  windowMs: 60_000,
});

const limitOauthConnectionMutate = createRateLimitGuard({
  bucket: 'oauth-connection-mutate',
  max: 20,
  windowMs: 60_000,
});

function createOauthSensitiveRouteLimiter(keyPrefix: string, points = 20) {
  return new RateLimiterMemory({
    keyPrefix,
    points,
    duration: 60,
  });
}

const DEFAULT_OAUTH_CONNECTION_READ_LIMIT_POINTS = 60;
let oauthConnectionReadLimiter = createOauthSensitiveRouteLimiter(
  'oauth-connection-sensitive-read',
  DEFAULT_OAUTH_CONNECTION_READ_LIMIT_POINTS,
);
let oauthQuotaBatchRefreshLimiter = createOauthSensitiveRouteLimiter('oauth-connection-sensitive-quota-batch');
let oauthProxyUpdateLimiter = createOauthSensitiveRouteLimiter('oauth-connection-sensitive-proxy');
let oauthImportLimiter = createOauthSensitiveRouteLimiter('oauth-connection-sensitive-import');
let oauthRouteUnitCreateLimiter = createOauthSensitiveRouteLimiter('oauth-connection-sensitive-route-unit-create');
let oauthRouteUnitUpdateLimiter = createOauthSensitiveRouteLimiter('oauth-connection-sensitive-route-unit-update');
let oauthRouteUnitDeleteLimiter = createOauthSensitiveRouteLimiter('oauth-connection-sensitive-route-unit-delete');
const MAX_OAUTH_QUOTA_BATCH_SIZE = 100;

const OAUTH_CALLBACK_BAD_REQUEST_MESSAGES = new Set([
  'OAuth 回调地址无效',
  'OAuth 回调 state 不匹配',
  'invalid oauth callback url',
  'oauth callback state mismatch',
]);
const OAUTH_SESSION_NOT_FOUND_MESSAGES = new Set([
  'OAuth 会话不存在或已过期',
  'oauth session not found',
]);
const OAUTH_ACCOUNT_NOT_FOUND_MESSAGES = new Set([
  '没有找到这个 OAuth 连接，请刷新页面',
  '该连接不是 OAuth 管理账号',
  'oauth account not found',
  'account is not managed by oauth',
]);
const OAUTH_ROUTE_UNIT_NOT_FOUND_MESSAGES = new Set([
  '路由单元包含不存在的连接',
  '没有找到这个 OAuth 路由单元，请刷新页面',
  'oauth route unit accounts not found',
  'oauth route unit not found',
]);
const OAUTH_ROUTE_UNIT_CREATE_BAD_REQUEST_MESSAGES = new Set([
  '路由单元至少需要选择 2 个连接',
  '请填写路由单元名称',
  '路由单元调度策略无效',
  '所选连接已属于其他路由单元',
  '路由单元仅支持 OAuth 连接',
  '路由单元中的连接必须属于同一站点',
  '路由单元中的连接必须属于同一 OAuth 提供方',
  'oauth route unit requires at least 2 accounts',
  'oauth route unit name is required',
  'invalid oauth route unit strategy',
  'oauth route unit accounts already grouped',
  'oauth route unit only supports oauth accounts',
  'oauth route unit accounts must belong to the same site',
  'oauth route unit accounts must share the same provider',
]);
const OAUTH_ROUTE_UNIT_UPDATE_BAD_REQUEST_MESSAGES = new Set([
  '请填写路由单元名称',
  '路由单元调度策略无效',
  'oauth route unit name is required',
  'invalid oauth route unit strategy',
]);

export function resetOauthSensitiveRouteLimiterForTests(options: {
  points?: number;
  readPoints?: number;
} = {}): void {
  const points = options.points ?? 20;
  oauthConnectionReadLimiter = createOauthSensitiveRouteLimiter(
    'oauth-connection-sensitive-read',
    options.readPoints ?? DEFAULT_OAUTH_CONNECTION_READ_LIMIT_POINTS,
  );
  oauthQuotaBatchRefreshLimiter = createOauthSensitiveRouteLimiter('oauth-connection-sensitive-quota-batch', points);
  oauthProxyUpdateLimiter = createOauthSensitiveRouteLimiter('oauth-connection-sensitive-proxy', points);
  oauthImportLimiter = createOauthSensitiveRouteLimiter('oauth-connection-sensitive-import', points);
  oauthRouteUnitCreateLimiter = createOauthSensitiveRouteLimiter('oauth-connection-sensitive-route-unit-create', points);
  oauthRouteUnitUpdateLimiter = createOauthSensitiveRouteLimiter('oauth-connection-sensitive-route-unit-update', points);
  oauthRouteUnitDeleteLimiter = createOauthSensitiveRouteLimiter('oauth-connection-sensitive-route-unit-delete', points);
}

function sendOauthSensitiveRateLimit(reply: FastifyReply, error: unknown): void {
  const retryState = error instanceof RateLimiterRes ? error : null;
  const retryAfterSec = Math.max(1, Math.ceil((retryState?.msBeforeNext ?? 60_000) / 1000));
  reply.code(429).header('retry-after', String(retryAfterSec))
    .send({ message: '请求过于频繁，请稍后再试' });
}

async function limitOauthSensitiveRoute(request: FastifyRequest, reply: FastifyReply) {
  try {
    await oauthQuotaBatchRefreshLimiter.consume(rateLimitClientKey(getRequestClientIp(request)));
  } catch (error) {
    sendOauthSensitiveRateLimit(reply, error);
    return reply;
  }
}

const limitOauthCallback = createRateLimitGuard({
  bucket: 'oauth-callback',
  max: 30,
  windowMs: 60_000,
});

function parseOptionalProjectId(value: unknown): string | undefined | null {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed || undefined;
}

// X-Forwarded-Proto / X-Forwarded-Host are honored only when the peer is a
// configured TRUSTED_PROXIES entry: Fastify's request.protocol / request.host
// apply that trust decision (see buildFastifyOptions).
function resolveRequestOrigin(request: FastifyRequest): string | undefined {
  const protocol = request.protocol || 'http';
  const host = typeof request.host === 'string' ? request.host.trim() : '';
  if (!host) return undefined;
  return `${protocol}://${host}`;
}

export async function oauthRoutes(app: FastifyInstance) {
  app.post<{ Params: { state: string } }>(
    '/api/oauth/sessions/:state/commit-identity',
    { preHandler: [limitOauthSessionMutate] },
    async (request, reply) => {
      try {
        return await commitOauthIdentityChange(request.params.state, request.headers.authorization ?? '');
      } catch (error) {
        if (error instanceof ResourceIdentityError) return reply.code(error.statusCode).send({ message: error.message });
        throw error;
      }
    },
  );
  app.get('/api/oauth/providers', { preHandler: [limitOauthProviderRead] }, async () => ({
    defaults: getOauthProviderDefaults(),
    providers: listOauthProviders(),
  }));

  app.post<{ Params: { provider: string }; Body: unknown }>(
    '/api/oauth/providers/:provider/start',
    { preHandler: [limitOauthStart] },
    async (request, reply) => {
      const parsedBody = parseOauthStartPayload(request.body);
      if (!parsedBody.success) {
        return reply.code(400).send({ message: parsedBody.error });
      }

      const body = parsedBody.data;
      const rebindAccountId = body.accountId === undefined
        ? undefined
        : parseIntegerIdOrNull(body.accountId);
      if (body.accountId !== undefined && rebindAccountId === null) {
        return reply.code(400).send({ message: '连接 ID 无效' });
      }
      const projectId = parseOptionalProjectId(body.projectId);
      if (body.projectId !== undefined && projectId === null) {
        return reply.code(400).send({ message: '项目 ID 无效' });
      }
      const normalizedProxyUrl = parseSiteProxyUrlInput(body.proxyUrl);
      if (normalizedProxyUrl.present && !normalizedProxyUrl.valid) {
        return reply.code(400).send({ message: '代理地址无效' });
      }

      try {
        return await startOauthProviderFlow({
          provider: request.params.provider,
          rebindAccountId: rebindAccountId ?? undefined,
          projectId: projectId ?? undefined,
          proxyUrl: normalizedProxyUrl.present ? normalizedProxyUrl.proxyUrl : undefined,
          useSystemProxy: body.useSystemProxy,
          requestOrigin: resolveRequestOrigin(request),
          initialStatus: body.initialStatus,
          identityChange: body.identityChange ? { ...body.identityChange, adminToken: request.headers.authorization ?? "" } : undefined,
        });
      } catch (error) {
        if (error instanceof ResourceIdentityError) return reply.code(error.statusCode).send({ message: error.message });
        return reply.code(404).send({ message: error instanceof Error ? error.message : '没有找到这个 OAuth 提供方' });
      }
    },
  );

  app.get<{ Params: { state: string } }>(
    '/api/oauth/sessions/:state',
    { preHandler: [limitOauthSessionRead] },
    async (request, reply) => {
      const session = getOauthSessionStatus(request.params.state);
      if (!session) {
        return reply.code(404).send({ message: 'OAuth 会话不存在或已过期' });
      }
      return session;
    },
  );

  app.post<{ Params: { state: string }; Body: unknown }>(
    '/api/oauth/sessions/:state/manual-callback',
    { preHandler: [limitOauthSessionMutate] },
    async (request, reply) => {
      const parsedBody = parseOauthManualCallbackPayload(request.body);
      if (!parsedBody.success) {
        return reply.code(400).send({ message: parsedBody.error });
      }

      const callbackUrl = typeof parsedBody.data.callbackUrl === 'string'
        ? parsedBody.data.callbackUrl.trim()
        : '';
      if (!callbackUrl) {
        return reply.code(400).send({ message: 'OAuth 回调地址无效' });
      }
      try {
        return await submitOauthManualCallback({
          state: request.params.state,
          callbackUrl,
        });
      } catch (error) {
        if (error instanceof ResourceIdentityError) return reply.code(error.statusCode).send({ message: error.message });
        const message = error instanceof Error ? error.message : '提交 OAuth 回调失败';
        if (OAUTH_CALLBACK_BAD_REQUEST_MESSAGES.has(message)) {
          return reply.code(400).send({ message });
        }
        if (OAUTH_SESSION_NOT_FOUND_MESSAGES.has(message)) {
          return reply.code(404).send({ message });
        }
        return reply.code(500).send({ message });
      }
    },
  );

  app.get<{ Querystring: { limit?: string; offset?: string; beforeId?: string; accountId?: string; siteId?: string; view?: string } }>(
    '/api/oauth/connections',
    { preHandler: [limitOauthConnectionRead] },
    async (request, reply) => {
      try {
        await oauthConnectionReadLimiter.consume(request.ip);
      } catch (error) {
        sendOauthSensitiveRateLimit(reply, error);
        return;
      }
      const limit = request.query.limit === undefined ? undefined : parseIntegerIdOrNull(request.query.limit);
      const beforeId = request.query.beforeId === undefined ? undefined : parseIntegerIdOrNull(request.query.beforeId);
      const accountId = request.query.accountId === undefined ? undefined : parseIntegerIdOrNull(request.query.accountId);
      const siteId = request.query.siteId === undefined ? undefined : Number(request.query.siteId);
      if (siteId !== undefined && (!Number.isSafeInteger(siteId) || siteId <= 0 || !/^[1-9]\d*$/.test(request.query.siteId ?? ''))) {
        return reply.code(400).send({ message: '站点 ID 无效' });
      }
      const offset = request.query.offset === undefined
        ? undefined
        : (() => {
          if (typeof request.query.offset !== 'string') return null;
          const parsed = Number.parseInt(request.query.offset.trim(), 10);
          return Number.isInteger(parsed) && parsed >= 0 ? parsed : null;
        })();
      if (request.query.limit !== undefined && limit === null) {
        return reply.code(400).send({ message: '分页条数 limit 无效' });
      }
      if (request.query.beforeId !== undefined && beforeId === null) {
        return reply.code(400).send({ message: '游标参数 beforeId 无效' });
      }
      if (request.query.accountId !== undefined && accountId === null) {
        return reply.code(400).send({ message: '连接 ID 无效' });
      }
      if (request.query.offset !== undefined && offset === null) {
        return reply.code(400).send({ message: '分页偏移 offset 无效' });
      }
      const result = await listOauthConnections({
        limit: limit ?? undefined,
        offset: offset ?? undefined,
        beforeId: beforeId ?? undefined,
        accountId: accountId ?? undefined,
        siteId,
      });
      if (request.query.view !== 'management') return result;
      reply.header('Cache-Control', 'no-store');
      return { ...result, items: result.items.map(({ proxyUrl, ...item }) => ({ ...item, hasProxy: Boolean(proxyUrl) })) };
    },
  );

  app.post<{ Params: { accountId: string }; Body: unknown }>(
    '/api/oauth/connections/:accountId/rebind',
    { preHandler: [limitOauthConnectionMutate] },
    async (request, reply) => {
      const parsedBody = parseOauthConnectionRebindPayload(request.body);
      if (!parsedBody.success) {
        return reply.code(400).send({ message: parsedBody.error });
      }

      const accountId = parseIntegerIdOrNull(request.params.accountId);
      if (accountId === null) {
        return reply.code(400).send({ message: '连接 ID 无效' });
      }
      const normalizedProxyUrl = parseSiteProxyUrlInput(parsedBody.data.proxyUrl);
      if (normalizedProxyUrl.present && !normalizedProxyUrl.valid) {
        return reply.code(400).send({ message: '代理地址无效' });
      }
      try {
        return await startOauthRebindFlow(
          accountId,
          {
            requestOrigin: resolveRequestOrigin(request),
            proxyUrl: normalizedProxyUrl.present ? normalizedProxyUrl.proxyUrl : undefined,
            useSystemProxy: parsedBody.data.useSystemProxy,
          },
        );
      } catch (error: any) {
        if (error instanceof ResourceIdentityError) return reply.code(error.statusCode).send({ message: error.message });
        return reply.code(404).send({ message: error?.message || '没有找到这个 OAuth 连接，请刷新页面' });
      }
    },
  );

  app.patch<{ Params: { accountId: string }; Body: unknown }>(
    '/api/oauth/connections/:accountId/proxy',
    { preHandler: [limitOauthConnectionMutate] },
    async (request, reply) => {
      try {
        await oauthProxyUpdateLimiter.consume(rateLimitClientKey(getRequestClientIp(request)));
      } catch (error) {
        sendOauthSensitiveRateLimit(reply, error);
        return;
      }
      const parsedBody = parseOauthConnectionProxyUpdatePayload(request.body);
      if (!parsedBody.success) {
        return reply.code(400).send({ message: parsedBody.error });
      }

      const accountId = parseIntegerIdOrNull(request.params.accountId);
      if (accountId === null) {
        return reply.code(400).send({ message: '连接 ID 无效' });
      }
      const normalizedProxyUrl = parseSiteProxyUrlInput(parsedBody.data.proxyUrl);
      if (normalizedProxyUrl.present && !normalizedProxyUrl.valid) {
        return reply.code(400).send({ message: '代理地址无效' });
      }
      try {
        return await updateOauthConnectionProxySettings({
          accountId,
          proxyUrl: normalizedProxyUrl.present ? normalizedProxyUrl.proxyUrl : undefined,
          useSystemProxy: parsedBody.data.useSystemProxy,
        });
      } catch (error: any) {
        if (error instanceof AccountUpdateConflictError) return reply.code(error.statusCode).send({ message: error.message });
        const message = error?.message || '没有找到这个 OAuth 连接，请刷新页面';
        if (OAUTH_ACCOUNT_NOT_FOUND_MESSAGES.has(message)) {
          return reply.code(404).send({ message });
        }
        request.log.error({ err: error }, 'oauth proxy update failed');
        return reply.code(500).send({ message });
      }
    },
  );

  app.delete<{ Params: { accountId: string } }>(
    '/api/oauth/connections/:accountId',
    { preHandler: [limitOauthConnectionMutate] },
    async (request, reply) => {
      const accountId = parseIntegerIdOrNull(request.params.accountId);
      if (accountId === null) {
        return reply.code(400).send({ message: '连接 ID 无效' });
      }
      try {
        return await deleteOauthConnection(accountId);
      } catch (error: any) {
        return reply.code(404).send({ message: error?.message || '没有找到这个 OAuth 连接，请刷新页面' });
      }
    },
  );

  app.post<{ Params: { accountId: string } }>(
    '/api/oauth/connections/:accountId/quota/refresh',
    { preHandler: [limitOauthConnectionMutate] },
    async (request, reply) => {
      const accountId = parseIntegerIdOrNull(request.params.accountId);
      if (accountId === null) {
        return reply.code(400).send({ message: '连接 ID 无效' });
      }
      try {
        return await refreshOauthConnectionQuota(accountId);
      } catch (error: any) {
        return reply.code(404).send({ message: error?.message || '没有找到这个 OAuth 连接，请刷新页面' });
      }
    },
  );

  app.post<{ Body: unknown }>(
    '/api/oauth/connections/quota/refresh-batch',
    { preHandler: [limitOauthConnectionMutate, limitOauthSensitiveRoute] },
    async (request, reply) => {
      const parsedBody = parseOauthQuotaBatchRefreshPayload(request.body);
      if (!parsedBody.success) {
        return reply.code(400).send({ message: parsedBody.error });
      }
      const accountIds = Array.isArray(parsedBody.data.accountIds) ? parsedBody.data.accountIds : [];
      if (accountIds.length === 0) {
        return reply.code(400).send({ message: '请先选择要刷新额度的连接' });
      }
      if (accountIds.length > MAX_OAUTH_QUOTA_BATCH_SIZE) {
        return reply.code(400).send({
          message: `单次最多选择 ${MAX_OAUTH_QUOTA_BATCH_SIZE} 个连接`,
        });
      }
      return refreshOauthConnectionQuotaBatch(accountIds);
    },
  );

  app.post<{ Body: unknown }>(
    '/api/oauth/import',
    { preHandler: [limitOauthConnectionMutate] },
    async (request, reply) => {
      try {
        await oauthImportLimiter.consume(rateLimitClientKey(getRequestClientIp(request)));
      } catch (error) {
        sendOauthSensitiveRateLimit(reply, error);
        return;
      }
      const parsedBody = parseOauthImportPayload(request.body);
      if (!parsedBody.success) {
        return reply.code(400).send({ message: parsedBody.error });
      }
      const hasBatchItems = Array.isArray(parsedBody.data.items) && parsedBody.data.items.length > 0;
      const data = parsedBody.data.data;
      if (!hasBatchItems && (!data || typeof data !== 'object' || Array.isArray(data))) {
        return reply.code(400).send({ message: '导入内容必须是原生 OAuth JSON 对象' });
      }
      const normalizedProxyUrl = parseSiteProxyUrlInput(parsedBody.data.proxyUrl);
      if (normalizedProxyUrl.present && !normalizedProxyUrl.valid) {
        return reply.code(400).send({ message: '代理地址无效' });
      }
      try {
        return await importOauthConnectionsFromNativeJson({
          data,
          items: hasBatchItems ? parsedBody.data.items : undefined,
          proxyUrl: normalizedProxyUrl.present ? normalizedProxyUrl.proxyUrl : undefined,
          useSystemProxy: parsedBody.data.useSystemProxy,
        });
      } catch (error: any) {
        const message = error?.message || 'OAuth 导入失败';
        if (error instanceof AccountUpdateConflictError) return reply.code(error.statusCode).send({ message });
        if (error instanceof OauthImportValidationError) {
          return reply.code(400).send({ message });
        }
        request.log.error({ err: error }, 'oauth import failed');
        return reply.code(500).send({ message });
      }
    },
  );

  app.post<{ Body: unknown }>(
    '/api/oauth/route-units',
    { preHandler: [limitOauthConnectionMutate] },
    async (request, reply) => {
      try {
        await oauthRouteUnitCreateLimiter.consume(rateLimitClientKey(getRequestClientIp(request)));
      } catch (error) {
        sendOauthSensitiveRateLimit(reply, error);
        return;
      }
      const parsedBody = parseOauthRouteUnitCreatePayload(request.body);
      if (!parsedBody.success) {
        return reply.code(400).send({ message: parsedBody.error });
      }
      try {
        return await createOauthRouteUnit({
          accountIds: Array.isArray(parsedBody.data.accountIds) ? parsedBody.data.accountIds : [],
          name: parsedBody.data.name || '',
          strategy: parsedBody.data.strategy || 'round_robin',
        });
      } catch (error: any) {
        const message = error?.message || '创建 OAuth 路由单元失败';
        if (OAUTH_ROUTE_UNIT_NOT_FOUND_MESSAGES.has(message)) {
          return reply.code(404).send({ message });
        }
        if (OAUTH_ROUTE_UNIT_CREATE_BAD_REQUEST_MESSAGES.has(message)) {
          return reply.code(400).send({ message });
        }
        request.log.error({ err: error }, 'oauth route unit creation failed');
        return reply.code(500).send({ message });
      }
    },
  );

  app.patch<{ Params: { routeUnitId: string }; Body: unknown }>(
    '/api/oauth/route-units/:routeUnitId',
    { preHandler: [limitOauthConnectionMutate] },
    async (request, reply) => {
      try {
        await oauthRouteUnitUpdateLimiter.consume(rateLimitClientKey(getRequestClientIp(request)));
      } catch (error) {
        sendOauthSensitiveRateLimit(reply, error);
        return;
      }
      const parsedBody = parseOauthRouteUnitUpdatePayload(request.body);
      if (!parsedBody.success) {
        return reply.code(400).send({ message: parsedBody.error });
      }
      const routeUnitId = parseIntegerIdOrNull(request.params.routeUnitId);
      if (routeUnitId === null) {
        return reply.code(400).send({ message: '路由单元 ID 无效' });
      }
      try {
        return await updateOauthRouteUnit({
          routeUnitId,
          name: parsedBody.data.name,
          strategy: parsedBody.data.strategy,
        });
      } catch (error: any) {
        const message = error?.message || '更新 OAuth 路由单元失败';
        if (OAUTH_ROUTE_UNIT_NOT_FOUND_MESSAGES.has(message)) {
          return reply.code(404).send({ message });
        }
        if (OAUTH_ROUTE_UNIT_UPDATE_BAD_REQUEST_MESSAGES.has(message)) {
          return reply.code(400).send({ message });
        }
        request.log.error({ err: error }, 'oauth route unit update failed');
        return reply.code(500).send({ message });
      }
    },
  );

  app.delete<{ Params: { routeUnitId: string } }>(
    '/api/oauth/route-units/:routeUnitId',
    { preHandler: [limitOauthConnectionMutate] },
    async (request, reply) => {
      try {
        await oauthRouteUnitDeleteLimiter.consume(rateLimitClientKey(getRequestClientIp(request)));
      } catch (error) {
        sendOauthSensitiveRateLimit(reply, error);
        return;
      }
      const routeUnitId = parseIntegerIdOrNull(request.params.routeUnitId);
      if (routeUnitId === null) {
        return reply.code(400).send({ message: '路由单元 ID 无效' });
      }
      try {
        return await deleteOauthRouteUnit(routeUnitId);
      } catch (error: any) {
        const message = error?.message || '没有找到这个 OAuth 路由单元，请刷新页面';
        if (OAUTH_ROUTE_UNIT_NOT_FOUND_MESSAGES.has(message)) {
          return reply.code(404).send({ message });
        }
        request.log.error({ err: error }, 'oauth route unit deletion failed');
        return reply.code(500).send({ message });
      }
    },
  );

  app.get<{ Params: { provider: string }; Querystring: { state?: string; code?: string; error?: string } }>(
    '/api/oauth/callback/:provider',
    { preHandler: [limitOauthCallback] },
    async (request, reply) => {
      let succeeded = true;
      try {
        await handleOauthCallback({
          provider: request.params.provider,
          state: String(request.query.state || ''),
          code: request.query.code,
          error: request.query.error,
        });
      } catch {
        succeeded = false;
      }

      reply.type('text/html; charset=utf-8');
      return renderOauthCallbackPage(succeeded, request.headers['accept-language']);
    },
  );
}
