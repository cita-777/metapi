import { escapeHtml } from '../../shared/html.js';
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

function renderCallbackPage(message: string): string {
  return `<!doctype html>
<html lang="zh-CN">
  <head>
    <meta charset="utf-8" />
    <title>OAuth Callback</title>
  </head>
  <body>
    <script>window.close();</script>
    ${escapeHtml(message)}
  </body>
</html>`;
}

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
        return reply.code(400).send({ message: 'invalid account id' });
      }
      const projectId = parseOptionalProjectId(body.projectId);
      if (body.projectId !== undefined && projectId === null) {
        return reply.code(400).send({ message: 'invalid project id' });
      }
      const normalizedProxyUrl = parseSiteProxyUrlInput(body.proxyUrl);
      if (normalizedProxyUrl.present && !normalizedProxyUrl.valid) {
        return reply.code(400).send({ message: 'invalid proxy url' });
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
        return reply.code(404).send({ message: error instanceof Error ? error.message : 'oauth provider not found' });
      }
    },
  );

  app.get<{ Params: { state: string } }>(
    '/api/oauth/sessions/:state',
    { preHandler: [limitOauthSessionRead] },
    async (request, reply) => {
      const session = getOauthSessionStatus(request.params.state);
      if (!session) {
        return reply.code(404).send({ message: 'oauth session not found' });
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
        return reply.code(400).send({ message: 'invalid oauth callback url' });
      }
      try {
        return await submitOauthManualCallback({
          state: request.params.state,
          callbackUrl,
        });
      } catch (error) {
        if (error instanceof ResourceIdentityError) return reply.code(error.statusCode).send({ message: error.message });
        const message = error instanceof Error ? error.message : 'oauth callback submission failed';
        if (message === 'invalid oauth callback url' || message === 'oauth callback state mismatch') {
          return reply.code(400).send({ message });
        }
        if (message === 'oauth session not found') {
          return reply.code(404).send({ message });
        }
        return reply.code(500).send({ message });
      }
    },
  );

  app.get<{ Querystring: { limit?: string; offset?: string; beforeId?: string; accountId?: string; view?: string } }>(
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
      const offset = request.query.offset === undefined
        ? undefined
        : (() => {
          if (typeof request.query.offset !== 'string') return null;
          const parsed = Number.parseInt(request.query.offset.trim(), 10);
          return Number.isInteger(parsed) && parsed >= 0 ? parsed : null;
        })();
      if (request.query.limit !== undefined && limit === null) {
        return reply.code(400).send({ message: 'invalid limit' });
      }
      if (request.query.beforeId !== undefined && beforeId === null) {
        return reply.code(400).send({ message: 'invalid beforeId' });
      }
      if (request.query.accountId !== undefined && accountId === null) {
        return reply.code(400).send({ message: 'invalid accountId' });
      }
      if (request.query.offset !== undefined && offset === null) {
        return reply.code(400).send({ message: 'invalid offset' });
      }
      const result = await listOauthConnections({
        limit: limit ?? undefined,
        offset: offset ?? undefined,
        beforeId: beforeId ?? undefined,
        accountId: accountId ?? undefined,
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
        return reply.code(400).send({ message: 'invalid account id' });
      }
      const normalizedProxyUrl = parseSiteProxyUrlInput(parsedBody.data.proxyUrl);
      if (normalizedProxyUrl.present && !normalizedProxyUrl.valid) {
        return reply.code(400).send({ message: 'invalid proxy url' });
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
        return reply.code(404).send({ message: error?.message || 'oauth account not found' });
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
        return reply.code(400).send({ message: 'invalid account id' });
      }
      const normalizedProxyUrl = parseSiteProxyUrlInput(parsedBody.data.proxyUrl);
      if (normalizedProxyUrl.present && !normalizedProxyUrl.valid) {
        return reply.code(400).send({ message: 'invalid proxy url' });
      }
      try {
        return await updateOauthConnectionProxySettings({
          accountId,
          proxyUrl: normalizedProxyUrl.present ? normalizedProxyUrl.proxyUrl : undefined,
          useSystemProxy: parsedBody.data.useSystemProxy,
        });
      } catch (error: any) {
        if (error instanceof AccountUpdateConflictError) return reply.code(error.statusCode).send({ message: error.message });
        const message = error?.message || 'oauth account not found';
        if (message === 'oauth account not found' || message === 'account is not managed by oauth') {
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
        return reply.code(400).send({ message: 'invalid account id' });
      }
      try {
        return await deleteOauthConnection(accountId);
      } catch (error: any) {
        return reply.code(404).send({ message: error?.message || 'oauth account not found' });
      }
    },
  );

  app.post<{ Params: { accountId: string } }>(
    '/api/oauth/connections/:accountId/quota/refresh',
    { preHandler: [limitOauthConnectionMutate] },
    async (request, reply) => {
      const accountId = parseIntegerIdOrNull(request.params.accountId);
      if (accountId === null) {
        return reply.code(400).send({ message: 'invalid account id' });
      }
      try {
        return await refreshOauthConnectionQuota(accountId);
      } catch (error: any) {
        return reply.code(404).send({ message: error?.message || 'oauth account not found' });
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
        return reply.code(400).send({ message: 'accountIds is required' });
      }
      if (accountIds.length > MAX_OAUTH_QUOTA_BATCH_SIZE) {
        return reply.code(400).send({
          message: `accountIds must contain at most ${MAX_OAUTH_QUOTA_BATCH_SIZE} items`,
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
        return reply.code(400).send({ message: 'data must be a native oauth json object' });
      }
      const normalizedProxyUrl = parseSiteProxyUrlInput(parsedBody.data.proxyUrl);
      if (normalizedProxyUrl.present && !normalizedProxyUrl.valid) {
        return reply.code(400).send({ message: 'invalid proxy url' });
      }
      try {
        return await importOauthConnectionsFromNativeJson({
          data,
          items: hasBatchItems ? parsedBody.data.items : undefined,
          proxyUrl: normalizedProxyUrl.present ? normalizedProxyUrl.proxyUrl : undefined,
          useSystemProxy: parsedBody.data.useSystemProxy,
        });
      } catch (error: any) {
        const message = error?.message || 'oauth import failed';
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
        const message = error?.message || 'oauth route unit creation failed';
        if (message === 'oauth route unit accounts not found' || message === 'oauth route unit not found') {
          return reply.code(404).send({ message });
        }
        if (
          message === 'oauth route unit requires at least 2 accounts'
          || message === 'oauth route unit name is required'
          || message === 'invalid oauth route unit strategy'
          || message === 'oauth route unit accounts already grouped'
          || message === 'oauth route unit only supports oauth accounts'
          || message === 'oauth route unit accounts must belong to the same site'
          || message === 'oauth route unit accounts must share the same provider'
        ) {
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
        return reply.code(400).send({ message: 'invalid route unit id' });
      }
      try {
        return await updateOauthRouteUnit({
          routeUnitId,
          name: parsedBody.data.name,
          strategy: parsedBody.data.strategy,
        });
      } catch (error: any) {
        const message = error?.message || 'oauth route unit update failed';
        if (message === 'oauth route unit not found') {
          return reply.code(404).send({ message });
        }
        if (message === 'oauth route unit name is required' || message === 'invalid oauth route unit strategy') {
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
        return reply.code(400).send({ message: 'invalid route unit id' });
      }
      try {
        return await deleteOauthRouteUnit(routeUnitId);
      } catch (error: any) {
        const message = error?.message || 'oauth route unit not found';
        if (message === 'oauth route unit not found') {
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
      let message = 'OAuth callback received.';
      try {
        await handleOauthCallback({
          provider: request.params.provider,
          state: String(request.query.state || ''),
          code: request.query.code,
          error: request.query.error,
        });
        message = 'OAuth authorization succeeded. You can close this window.';
      } catch {
        message = 'OAuth authorization failed. Return to metapi and review the server logs.';
      }

      reply.type('text/html; charset=utf-8');
      return renderCallbackPage(message);
    },
  );
}
