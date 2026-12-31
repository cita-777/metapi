import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import { CODEX_CLIENT_VERSION } from '../../shared/codexClientIdentity.js';
import { withConfig } from '../../test-fixtures/withConfig.js';
import Database from 'better-sqlite3';
import type { FastifyInstance } from 'fastify';
import { eq, sql } from 'drizzle-orm';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

const fetchMock = vi.fn();
const undiciAgentCtorMock = vi.fn();
const undiciProxyAgentCtorMock = vi.fn();

vi.mock('undici', () => ({
  fetch: (...args: unknown[]) => fetchMock(...args),
  Agent: class MockUndiciAgent {
    constructor(...args: unknown[]) {
      undiciAgentCtorMock(...args);
    }
  },
  ProxyAgent: class MockUndiciProxyAgent {
    constructor(...args: unknown[]) {
      undiciProxyAgentCtorMock(...args);
    }
  },
}));

type DbModule = typeof import('../../db/index.js');
type RouteRefreshWorkflowModule = typeof import('../../services/routeRefreshWorkflow.js');

function buildJwt(payload: Record<string, unknown>) {
  const encode = (value: unknown) => Buffer.from(JSON.stringify(value))
    .toString('base64url');
  return `${encode({ alg: 'none', typ: 'JWT' })}.${encode(payload)}.signature`;
}

function codexUsage(weekly: number, hourly: number) {
  return Response.json({
    rate_limit: {
      primary_window: { used_percent: weekly, limit_window_seconds: 604800 },
      secondary_window: { used_percent: hourly, limit_window_seconds: 18000 },
    },
  });
}

function createDeferred<T>() {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

describe('oauth routes', { timeout: 15_000 }, () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];
  let rebuildRoutesOnly: RouteRefreshWorkflowModule['rebuildRoutesOnly'];
  let config: typeof import('../../config.js').config;

  beforeAll(async () => {
    vi.resetModules();

    ({ db, schema } = await migrateTestDb());
    const routesModule = await import('./oauth.js');
    const routeRefreshWorkflow = await import('../../services/routeRefreshWorkflow.js');
    const configModule = await import('../../config.js');
    rebuildRoutesOnly = routeRefreshWorkflow.rebuildRoutesOnly;
    config = configModule.config;

    const { adminHttpRoutes } = await import('./adminHttp.js');
    app = await createRouteApp(routesModule.oauthRoutes, adminHttpRoutes, (await import('../../trpc/index.js')).registerAdminRpc);
  });

  beforeEach(async () => {
    fetchMock.mockReset();
    undiciAgentCtorMock.mockReset();
    undiciProxyAgentCtorMock.mockReset();
    withConfig({ systemProxyUrl: '' });
    const { resetRequestRateLimitStore } = await import('../../middleware/requestRateLimit.js');

    resetRequestRateLimitStore();

    await db.delete(schema.routeChannels).run();
    await db.delete(schema.tokenRoutes).run();
    await db.delete(schema.tokenModelAvailability).run();
    await db.delete(schema.modelAvailability).run();
    await db.delete(schema.accountTokens).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.settings).run();
    await db.delete(schema.sites).run();
    const { invalidateSiteProxyCache } = await import('../../services/siteProxy.js');
    invalidateSiteProxyCache();
  });

  it('shares the session write limit between manual callback and identity confirmation', async () => {
    const sessionId = crypto.randomUUID();
    for (let i = 0; i < 30; i++) {
      const result = await app.inject({ method: 'POST', url: '/api/oauth/sessions/' + sessionId + '/callbacks', payload: { callbackUrl: 'http://localhost/' } });
      expect(result.statusCode).toBe(404);
    }
    const blocked = await app.inject({ method: 'POST', url: '/api/trpc/oauth.confirmIdentity', payload: { sessionId } });
    expect(blocked.statusCode).toBe(429);
    expect(Number(blocked.headers['retry-after'])).toBeGreaterThan(0);
  });

  it('lists multi-provider oauth metadata', async () => {
    const response = await app.inject({
      method: 'GET',
      url: '/api/oauth/providers',
    });

    expect(response.statusCode).toBe(200);
    expect(response.json().providers).toHaveLength(3);
    expect(response.json()).toMatchObject({
      defaults: {
        systemProxyConfigured: false,
      },
      providers: expect.arrayContaining([
        expect.objectContaining({
          provider: 'codex',
          platform: 'codex',
          enabled: true,
          loginType: 'oauth',
        }),
        expect.objectContaining({
          provider: 'claude',
          platform: 'claude',
          enabled: true,
          loginType: 'oauth',
        }),
        expect.objectContaining({
          provider: 'antigravity',
          platform: 'antigravity',
          enabled: true,
          loginType: 'oauth',
          requiresProjectId: false,
        }),
      ]),
    });
  });

  it('exposes system proxy defaults in oauth provider metadata when configured', async () => {
    config.systemProxyUrl = 'http://127.0.0.1:7890';

    const response = await app.inject({
      method: 'GET',
      url: '/api/oauth/providers',
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      defaults: {
        systemProxyConfigured: true,
      },
    });
  });

  it('reports when runtime system proxy is configured in oauth provider defaults', async () => {
    config.systemProxyUrl = 'http://127.0.0.1:7890';

    const response = await app.inject({
      method: 'GET',
      url: '/api/oauth/providers',
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      defaults: {
        systemProxyConfigured: true,
      },
    });
  });

  it('reports when the runtime system proxy is configured', async () => {
    config.systemProxyUrl = 'http://127.0.0.1:7890';

    const response = await app.inject({
      method: 'GET',
      url: '/api/oauth/providers',
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      defaults: {
        systemProxyConfigured: true,
      },
    });
  });

  it('普通连接切换到订阅或更换提供商必须显式准备身份变更', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'Claude', url: 'https://api.anthropic.com', platform: 'claude',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, username: 'ordinary', accessToken: 'local-fixture',
    }).returning().get();
    const subscription = await db.insert(schema.accounts).values({
      siteId: site.id, username: 'subscription', accessToken: 'subscription-fixture', oauthProvider: 'claude',
    }).returning().get();
    const prepare = { accountId: account.id, expectedRevision: account.identityRevision, siteId: site.id };
    const ordinary = await app.inject({
      method: 'POST', url: '/api/oauth/providers/claude/sessions', payload: { accountId: account.id },
    });
    const wrongProvider = await app.inject({
      method: 'POST', url: '/api/oauth/providers/codex/sessions', payload: { accountId: subscription.id },
    });
    const ambiguous = await app.inject({
      method: 'POST', url: '/api/oauth/providers/claude/sessions',
      payload: { accountId: subscription.id, identityChange: prepare },
    });
    const explicit = await app.inject({
      method: 'POST', url: '/api/trpc/oauth.prepareIdentity', headers: { authorization: 'Bearer fixture' }, payload: { provider: 'claude', identityChange: prepare },
    });
    expect(ordinary.statusCode).toBe(400);
    expect(wrongProvider.statusCode).toBe(400);
    expect(ambiguous.statusCode).toBe(400);
    expect(explicit.statusCode).toBe(200);
    expect(explicit.json().result.data).toMatchObject({ provider: 'claude' });
    expect(await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get())
      .toMatchObject({ identityRevision: 1, oauthProvider: null, accessToken: 'local-fixture' });
  });

  it('相同平台的自建站不能作为提供方的订阅重绑目标', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'Custom Claude', url: 'https://relay.example.test', platform: 'claude',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, accessToken: 'fixture', oauthProvider: 'claude',
    }).returning().get();
    const result = await app.inject({
      method: 'POST', url: `/api/oauth/connections/${account.id}/sessions`, payload: { expectedIdentityRevision: 1 },
    });
    expect(result.statusCode).toBe(422);
    expect(await db.select().from(schema.sites).all()).toHaveLength(1);
  });

  it('rejects malformed oauth payloads at the route boundary', async () => {
    const invalidStartResponse = await app.inject({
      method: 'POST',
      url: '/api/oauth/providers/antigravity/sessions',
      payload: {
        accountId: '1',
      },
    });
    expect(invalidStartResponse.statusCode).toBe(400);
    expect(invalidStartResponse.json()).toMatchObject({
      code: 'BAD_REQUEST',
    });

    const startResponse = await app.inject({
      method: 'POST',
      payload: {}, url: '/api/oauth/providers/antigravity/sessions',
      headers: {
        host: 'metapi.example',
        'x-forwarded-proto': 'https',
      },
    });
    expect(startResponse.statusCode).toBe(201);
    const { sessionId } = startResponse.json();

    const invalidCallbackResponse = await app.inject({
      method: 'POST',
      url: `/api/oauth/sessions/${sessionId}/callbacks`,
      payload: {
        callbackUrl: 123,
      },
    });
    expect(invalidCallbackResponse.statusCode).toBe(400);
    expect(invalidCallbackResponse.json()).toMatchObject({
      code: 'BAD_REQUEST',
    });

    const invalidRebindResponse = await app.inject({
      method: 'POST',
      url: '/api/oauth/connections/1/sessions',
      payload: {
        expectedIdentityRevision: 1,
        proxyUrl: 123,
      },
    });
    expect(invalidRebindResponse.statusCode).toBe(400);
    expect(invalidRebindResponse.json()).toMatchObject({
      code: 'BAD_REQUEST',
    });

    const invalidUseSystemProxyResponse = await app.inject({
      method: 'POST',
      url: '/api/oauth/providers/antigravity/sessions',
      payload: {
        useSystemProxy: 'yes',
      },
    });
    expect(invalidUseSystemProxyResponse.statusCode).toBe(400);
    expect(invalidUseSystemProxyResponse.json()).toMatchObject({
      code: 'BAD_REQUEST',
    });

    const invalidProxyPatchResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/oauth.updateProxy',
      payload: {
        accountId: 1, expectedIdentityRevision: 1,
        useSystemProxy: 'yes',
      },
    });
    expect(invalidProxyPatchResponse.statusCode).toBe(400);
    expect(invalidProxyPatchResponse.json()).toMatchObject({
      error: { data: { code: 'BAD_REQUEST' } },
    });
  });

  it('starts an antigravity oauth session and returns provider metadata', async () => {
    const startResponse = await app.inject({
      method: 'POST',
      payload: {}, url: '/api/oauth/providers/antigravity/sessions',
      headers: {
        host: 'metapi.example',
        'x-forwarded-proto': 'https',
      },
    });

    expect(startResponse.statusCode).toBe(201);
    const startBody = startResponse.json() as {
      provider: string;
      sessionId: string;
      authorizationUrl: string;
      instructions?: {
        redirectUri: string;
        callbackPort: number;
        callbackPath: string;
        manualCallbackDelayMs: number;
      };
    };
    expect(startBody.provider).toBe('antigravity');
    expect(new URL(startBody.authorizationUrl).searchParams.get('state')!).toMatch(/^[a-zA-Z0-9_-]{20,}$/);
    expect(startBody.authorizationUrl).toContain('https://accounts.google.com/o/oauth2/v2/auth?');
    expect(startBody.authorizationUrl).toContain(encodeURIComponent('http://localhost:51121/oauth-callback'));
    expect(startBody.authorizationUrl).toContain(`state=${encodeURIComponent(new URL(startBody.authorizationUrl).searchParams.get('state')!)}`);
    expect(startBody.instructions).toMatchObject({
      redirectUri: 'http://localhost:51121/oauth-callback',
      callbackPort: 51121,
      callbackPath: '/oauth-callback',
      manualCallbackDelayMs: 15000,
    });
  });

  it('discovers the Antigravity project via onboardUser polling when loadCodeAssist does not return one', async () => {
    fetchMock
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          access_token: 'antigravity-access-token',
          refresh_token: 'antigravity-refresh-token',
          expires_in: 3600,
          token_type: 'Bearer',
          scope: 'cloud-platform',
        }),
        text: async () => JSON.stringify({ ok: true }),
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({ email: 'antigravity-user@example.com' }),
        text: async () => JSON.stringify({ email: 'antigravity-user@example.com' }),
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          allowedTiers: [
            { id: 'legacy-tier', isDefault: true },
          ],
        }),
        text: async () => JSON.stringify({ ok: true }),
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          done: false,
        }),
        text: async () => JSON.stringify({ done: false }),
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          done: true,
          response: {
            cloudaicompanionProject: {
              id: 'antigravity-auto-project',
            },
          },
        }),
        text: async () => JSON.stringify({ done: true }),
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          models: {
            'gemini-3-pro-preview': { displayName: 'Gemini 3 Pro Preview' },
          },
        }),
        text: async () => JSON.stringify({ ok: true }),
      });

    const startResponse = await app.inject({
      method: 'POST',
      payload: {}, url: '/api/oauth/providers/antigravity/sessions',
      headers: {
        host: 'metapi.example',
        'x-forwarded-proto': 'https',
      },
    });
    expect(startResponse.statusCode).toBe(201);
    const startBody = startResponse.json() as { sessionId: string; authorizationUrl: string };

    const callbackResponse = await app.inject({
      method: 'POST',
      url: `/api/oauth/sessions/${startBody.sessionId}/callbacks`,
      payload: {
        callbackUrl: `http://localhost:51121/oauth-callback?state=${encodeURIComponent(new URL(startBody.authorizationUrl).searchParams.get('state')!)}&code=antigravity-oauth-code-123`,
      },
    });
    expect(callbackResponse.statusCode).toBe(200);
    expect(callbackResponse.json()).toMatchObject({ sessionId: startBody.sessionId, status: 'success' });

    const sessionResponse = await app.inject({
      method: 'GET',
      url: `/api/oauth/sessions/${startBody.sessionId}`,
    });
    expect(sessionResponse.statusCode).toBe(200);
    expect(sessionResponse.json()).toMatchObject({
      provider: 'antigravity',
      status: 'success',
    });

    const accounts = await db.select().from(schema.accounts).all();
    expect(accounts).toHaveLength(1);
    expect(accounts[0]).toMatchObject({
      oauthProvider: 'antigravity',
      oauthProjectId: 'antigravity-auto-project',
      username: 'antigravity-user@example.com',
      accessToken: 'antigravity-access-token',
    });

    const parsed = JSON.parse(accounts[0]?.extraConfig || '{}');
    expect(parsed.oauth).toMatchObject({
      email: 'antigravity-user@example.com',
      refreshToken: 'antigravity-refresh-token',
    });
    expect(parsed.oauth).not.toHaveProperty('provider');
    expect(parsed.oauth).not.toHaveProperty('projectId');

    expect(String(fetchMock.mock.calls[2]?.[0] || '')).toContain('/v1internal:loadCodeAssist');
    expect(String(fetchMock.mock.calls[3]?.[0] || '')).toContain('/v1internal:onboardUser');
    expect(String(fetchMock.mock.calls[4]?.[0] || '')).toContain('/v1internal:onboardUser');
  });

  it('ignores X-Forwarded-Host from untrusted peers when building ssh tunnel hints', async () => {
    const startResponse = await app.inject({
      method: 'POST',
      payload: {}, url: '/api/oauth/providers/codex/sessions',
      headers: {
        host: 'metapi.example',
        'x-forwarded-host': 'attacker.invalid',
      },
    });

    expect(startResponse.statusCode).toBe(201);
    const startBody = startResponse.json() as { instructions?: { sshTunnelCommand?: string } };
    expect(startBody.instructions?.sshTunnelCommand).toBe('ssh -L 1455:127.0.0.1:1455 root@metapi.example -p 22');
  });

  it('starts a codex oauth session and exposes pending status', async () => {
    const startResponse = await app.inject({
      method: 'POST',
      payload: {}, url: '/api/oauth/providers/codex/sessions',
      headers: {
        host: 'metapi.example',
        'x-forwarded-proto': 'https',
      },
    });

    expect(startResponse.statusCode).toBe(201);
    const startBody = startResponse.json() as {
      provider: string;
      sessionId: string;
      authorizationUrl: string;
      instructions?: {
        redirectUri: string;
        callbackPort: number;
        callbackPath: string;
        manualCallbackDelayMs: number;
        sshTunnelCommand?: string;
      };
    };
    expect(startBody.provider).toBe('codex');
    expect(new URL(startBody.authorizationUrl).searchParams.get('state')!).toMatch(/^[a-zA-Z0-9_-]{20,}$/);
    expect(startBody.authorizationUrl).toContain('https://auth.openai.com/oauth/authorize?');
    expect(startBody.authorizationUrl).toContain('client_id=');
    expect(startBody.authorizationUrl).toContain(encodeURIComponent('http://localhost:1455/auth/callback'));
    expect(startBody.authorizationUrl).toContain(`state=${encodeURIComponent(new URL(startBody.authorizationUrl).searchParams.get('state')!)}`);
    expect(startBody.authorizationUrl).toContain('code_challenge=');
    expect(startBody.instructions).toMatchObject({
      redirectUri: 'http://localhost:1455/auth/callback',
      callbackPort: 1455,
      callbackPath: '/auth/callback',
      manualCallbackDelayMs: 15000,
      sshTunnelCommand: 'ssh -L 1455:127.0.0.1:1455 root@metapi.example -p 22',
    });

    const sessionResponse = await app.inject({
      method: 'GET',
      url: `/api/oauth/sessions/${startBody.sessionId}`,
    });
    expect(sessionResponse.statusCode).toBe(200);
    expect(sessionResponse.json()).toMatchObject({
      provider: 'codex',
      sessionId: startBody.sessionId,
      status: 'pending',
    });
  });

  it('keeps the codex loopback callback for local origins', async () => {
    const startResponse = await app.inject({
      method: 'POST',
      payload: {}, url: '/api/oauth/providers/codex/sessions',
      headers: {
        host: 'localhost:4000',
      },
    });

    expect(startResponse.statusCode).toBe(201);
    const startBody = startResponse.json() as {
      provider: string;
      sessionId: string;
      authorizationUrl: string;
    };
    expect(startBody.provider).toBe('codex');
    expect(startBody.authorizationUrl).toContain(encodeURIComponent('http://localhost:1455/auth/callback'));
    expect(startBody.authorizationUrl).not.toContain(encodeURIComponent('http://localhost:4000/api/oauth/callback/codex'));
  });

  it('handles manual codex callback submission, creates oauth-backed account, and discovers plan models', async () => {
    const jwt = buildJwt({
      email: 'codex-user@example.com',
      'https://api.openai.com/auth': {
        chatgpt_account_id: 'chatgpt-account-123',
        chatgpt_plan_type: 'plus',
      },
    });
    fetchMock
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          access_token: 'oauth-access-token',
          refresh_token: 'oauth-refresh-token',
          id_token: jwt,
          expires_in: 3600,
          token_type: 'Bearer',
        }),
        text: async () => JSON.stringify({ ok: true }),
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          models: [
            { id: 'gpt-5.2-codex' },
            { id: 'gpt-5' },
            { id: 'gpt-5.4' },
          ],
        }),
        text: async () => JSON.stringify({ ok: true }),
      });

    const startResponse = await app.inject({
      method: 'POST',
      url: '/api/oauth/providers/codex/sessions',
      headers: {
        host: 'metapi.example',
        'x-forwarded-proto': 'https',
      },
      payload: {
        proxyUrl: 'http://127.0.0.1:7890',
      },
    });
    const startBody = startResponse.json() as { sessionId: string; authorizationUrl: string };

    const callbackResponse = await app.inject({
      method: 'POST',
      url: `/api/oauth/sessions/${startBody.sessionId}/callbacks`,
      payload: {
        callbackUrl: `http://localhost:1455/auth/callback?state=${encodeURIComponent(new URL(startBody.authorizationUrl).searchParams.get('state')!)}&code=oauth-code-123`,
      },
    });
    expect(callbackResponse.statusCode).toBe(200);
    expect(callbackResponse.json()).toMatchObject({ sessionId: startBody.sessionId, status: 'success' });
    expect(String(fetchMock.mock.calls[0]?.[1]?.body || '')).toContain(
      'redirect_uri=http%3A%2F%2Flocalhost%3A1455%2Fauth%2Fcallback',
    );
    expect(fetchMock.mock.calls[0]?.[1]?.dispatcher).toBeDefined();

    const sessionResponse = await app.inject({
      method: 'GET',
      url: `/api/oauth/sessions/${startBody.sessionId}`,
    });
    expect(sessionResponse.statusCode).toBe(200);
    const sessionBody = sessionResponse.json() as {
      provider: string;
      status: string;
      accountId?: number;
      siteId?: number;
    };
    expect(sessionBody).toMatchObject({
      provider: 'codex',
      status: 'success',
    });
    expect(sessionBody.accountId).toBeTypeOf('number');
    expect(sessionBody.siteId).toBeTypeOf('number');

    const sites = await db.select().from(schema.sites).all();
    expect(sites).toHaveLength(1);
    expect(sites[0]).toMatchObject({
      platform: 'codex',
      url: 'https://chatgpt.com/backend-api/codex',
      status: 'active',
    });

    const accounts = await db.select().from(schema.accounts).all();
    expect(accounts).toHaveLength(1);
    expect(accounts[0]).toMatchObject({
      siteId: sites[0]?.id,
      username: 'codex-user@example.com',
      accessToken: 'oauth-access-token',
      checkinEnabled: false,
      status: 'active',
    });
    expect(JSON.parse(accounts[0]?.extraConfig || '{}')).toMatchObject({
      credentialMode: 'session',
      proxyUrl: 'http://127.0.0.1:7890',
      oauth: {
        email: 'codex-user@example.com',
        planType: 'plus',
        refreshToken: 'oauth-refresh-token',
        idToken: jwt,
      },
    });
    const codexStoredOauth = JSON.parse(accounts[0]?.extraConfig || '{}').oauth;
    expect(codexStoredOauth).not.toHaveProperty('provider');
    expect(codexStoredOauth).not.toHaveProperty('accountId');

    const models = await db.select().from(schema.modelAvailability).all();
    const modelNames = models.map((row) => row.modelName);
    expect(modelNames.sort()).toEqual(['gpt-5', 'gpt-5.2-codex', 'gpt-5.4']);
  });

  it('uses the stored account proxy when refreshing a codex oauth access token', async () => {
    const { refreshOauthAccessToken } = await import('../../services/oauth/credentials.js');
    const refreshJwt = buildJwt({
      email: 'codex-refreshed@example.com',
      'https://api.openai.com/auth': {
        chatgpt_account_id: 'chatgpt-account-refresh',
        chatgpt_plan_type: 'team',
      },
    });
    const site = await db.insert(schema.sites).values({
      name: 'ChatGPT Codex OAuth',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
      status: 'active',
    }).returning().get();
    const existing = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'codex-existing@example.com',
      accessToken: 'oauth-access-token-old',
      apiToken: null,
      checkinEnabled: false,
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'chatgpt-account-refresh',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        proxyUrl: 'http://127.0.0.1:7890',
        oauth: {
          email: 'codex-existing@example.com',
          refreshToken: 'oauth-refresh-token-old',
          idToken: refreshJwt,
        },
      }),
    }).returning().get();
    fetchMock.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({
        access_token: 'oauth-access-token-new',
        refresh_token: 'oauth-refresh-token-new',
        id_token: refreshJwt,
        expires_in: 3600,
        token_type: 'Bearer',
      }),
      text: async () => JSON.stringify({ ok: true }),
    });

    const refreshed = await refreshOauthAccessToken(existing.id);

    expect(refreshed.accessToken).toBe('oauth-access-token-new');
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0]?.[1]?.dispatcher).toBeDefined();

    const updated = await db.select().from(schema.accounts).where(eq(schema.accounts.id, existing.id)).get();
    expect(updated?.accessToken).toBe('oauth-access-token-new');
    expect(JSON.parse(updated?.extraConfig || '{}')).toMatchObject({
      proxyUrl: 'http://127.0.0.1:7890',
      oauth: {
        refreshToken: 'oauth-refresh-token-new',
      },
    });
  });

  it('includes dispatcher for codex token exchange when oauth site enables the system proxy', async () => {
    const jwt = buildJwt({
      email: 'codex-proxy@example.com',
      'https://api.openai.com/auth': {
        chatgpt_account_id: 'chatgpt-account-proxy',
        chatgpt_plan_type: 'plus',
      },
    });
    await db.insert(schema.settings).values({
      key: 'system_proxy_url',
      value: JSON.stringify('http://127.0.0.1:7890'),
    }).run();
    await db.insert(schema.sites).values({
      name: 'ChatGPT Codex OAuth',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
      status: 'active',
      useSystemProxy: true,
    }).run();

    fetchMock
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          access_token: 'oauth-access-token',
          refresh_token: 'oauth-refresh-token',
          id_token: jwt,
          expires_in: 3600,
          token_type: 'Bearer',
        }),
        text: async () => JSON.stringify({ ok: true }),
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          models: [{ id: 'gpt-5.4' }],
        }),
        text: async () => JSON.stringify({ ok: true }),
      });

    const startResponse = await app.inject({
      method: 'POST',
      payload: {}, url: '/api/oauth/providers/codex/sessions',
      headers: {
        host: 'metapi.example',
        'x-forwarded-proto': 'https',
      },
    });
    expect(startResponse.statusCode).toBe(201);
    const startBody = startResponse.json() as { sessionId: string; authorizationUrl: string };

    const callbackResponse = await app.inject({
      method: 'POST',
      url: `/api/oauth/sessions/${startBody.sessionId}/callbacks`,
      payload: {
        callbackUrl: `http://localhost:1455/auth/callback?state=${encodeURIComponent(new URL(startBody.authorizationUrl).searchParams.get('state')!)}&code=oauth-code-proxy`,
      },
    });
    expect(callbackResponse.statusCode).toBe(200);
    const codexTokenCall = fetchMock.mock.calls.find((call) => String(call[0] || '') === 'https://auth.openai.com/oauth/token');
    const codexTokenFetchInit = codexTokenCall?.[1] as Record<string, unknown> | undefined;
    expect(codexTokenFetchInit).toEqual(expect.objectContaining({
      dispatcher: expect.anything(),
    }));
  });

  it('includes dispatcher for codex token exchange when oauth start explicitly requests the system proxy', async () => {
    const jwt = buildJwt({
      email: 'codex-system-proxy@example.com',
      'https://api.openai.com/auth': {
        chatgpt_account_id: 'chatgpt-account-system-proxy',
        chatgpt_plan_type: 'plus',
      },
    });
    config.systemProxyUrl = 'http://127.0.0.1:7890';

    fetchMock
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          access_token: 'oauth-access-token-system',
          refresh_token: 'oauth-refresh-token-system',
          id_token: jwt,
          expires_in: 3600,
          token_type: 'Bearer',
        }),
        text: async () => JSON.stringify({ ok: true }),
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          models: [{ id: 'gpt-5.4' }],
        }),
        text: async () => JSON.stringify({ ok: true }),
      });

    const startResponse = await app.inject({
      method: 'POST',
      url: '/api/oauth/providers/codex/sessions',
      headers: {
        host: 'metapi.example',
        'x-forwarded-proto': 'https',
      },
      payload: {
        useSystemProxy: true,
      },
    });
    expect(startResponse.statusCode).toBe(201);
    const startBody = startResponse.json() as { sessionId: string; authorizationUrl: string };

    const callbackResponse = await app.inject({
      method: 'POST',
      url: `/api/oauth/sessions/${startBody.sessionId}/callbacks`,
      payload: {
        callbackUrl: `http://localhost:1455/auth/callback?state=${encodeURIComponent(new URL(startBody.authorizationUrl).searchParams.get('state')!)}&code=oauth-code-system-proxy`,
      },
    });
    expect(callbackResponse.statusCode).toBe(200);

    const codexTokenCall = fetchMock.mock.calls.find((call) => String(call[0] || '') === 'https://auth.openai.com/oauth/token');
    const codexTokenFetchInit = codexTokenCall?.[1] as Record<string, unknown> | undefined;
    expect(codexTokenFetchInit).toEqual(expect.objectContaining({
      dispatcher: expect.anything(),
    }));

    const accounts = await db.select().from(schema.accounts).all();
    expect(accounts).toHaveLength(1);
    expect(JSON.parse(accounts[0]?.extraConfig || '{}')).toMatchObject({
      useSystemProxy: true,
      oauth: {
        email: 'codex-system-proxy@example.com',
      },
    });
  });

  it('falls back to the site proxy during rebind exchange when clearing an account proxy override', async () => {
    const originalJwt = buildJwt({
      email: 'codex-clear@example.com',
      'https://api.openai.com/auth': {
        chatgpt_account_id: 'chatgpt-account-clear-existing',
        chatgpt_plan_type: 'plus',
      },
    });
    const reboundJwt = buildJwt({
      email: 'codex-clear@example.com',
      'https://api.openai.com/auth': {
        chatgpt_account_id: 'chatgpt-account-clear-existing',
        chatgpt_plan_type: 'team',
      },
    });
    await db.insert(schema.settings).values({
      key: 'system_proxy_url',
      value: JSON.stringify('http://127.0.0.1:7890'),
    }).run();
    const site = await db.insert(schema.sites).values({
      name: 'ChatGPT Codex OAuth',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
      status: 'active',
      useSystemProxy: true,
    }).returning().get();
    const existing = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'codex-clear@example.com',
      accessToken: 'stable-access-token',
      apiToken: null,
      checkinEnabled: false,
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'chatgpt-account-clear-existing',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        proxyUrl: 'http://127.0.0.1:9999',
        oauth: {
          provider: 'codex',
          accountId: 'chatgpt-account-clear-existing',
          accountKey: 'chatgpt-account-clear-existing',
          email: 'codex-clear@example.com',
          planType: 'plus',
          refreshToken: 'stable-refresh-token',
          idToken: originalJwt,
        },
      }),
    }).returning().get();

    fetchMock
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          access_token: 'rebound-access-token',
          refresh_token: 'rebound-refresh-token',
          id_token: reboundJwt,
          expires_in: 3600,
          token_type: 'Bearer',
        }),
        text: async () => JSON.stringify({ ok: true }),
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          models: [{ id: 'gpt-5.4' }],
        }),
        text: async () => JSON.stringify({ ok: true }),
      });

    const startResponse = await app.inject({
      method: 'POST',
      url: `/api/oauth/connections/${existing.id}/sessions`,
      headers: {
        host: 'metapi.example',
        'x-forwarded-proto': 'https',
      },
      payload: {
        expectedIdentityRevision: 1,
        proxyUrl: null,
      },
    });
    expect(startResponse.statusCode).toBe(201);
    const startBody = startResponse.json() as { sessionId: string; authorizationUrl: string };

    const callbackResponse = await app.inject({
      method: 'POST',
      url: `/api/oauth/sessions/${startBody.sessionId}/callbacks`,
      payload: {
        callbackUrl: `http://localhost:1455/auth/callback?state=${encodeURIComponent(new URL(startBody.authorizationUrl).searchParams.get('state')!)}&code=oauth-code-clear-proxy`,
      },
    });
    expect(callbackResponse.statusCode).toBe(200);

    const codexTokenCall = fetchMock.mock.calls.find((call) => String(call[0] || '') === 'https://auth.openai.com/oauth/token');
    const codexTokenFetchInit = codexTokenCall?.[1] as Record<string, unknown> | undefined;
    expect(codexTokenFetchInit).toEqual(expect.objectContaining({
      dispatcher: expect.anything(),
    }));

    const stored = await db.select().from(schema.accounts).where(eq(schema.accounts.id, existing.id)).get();
    expect(stored?.accessToken).toBe('rebound-access-token');
    expect(stored?.oauthAccountKey).toBe('chatgpt-account-clear-existing');
    expect(JSON.parse(stored?.extraConfig || '{}')).toMatchObject({
      proxyUrl: null,
      oauth: {
        refreshToken: 'rebound-refresh-token',
        idToken: reboundJwt,
      },
    });
  });

  it('reports an identity conflict while saving proxy settings', async () => {
    const service = await import('../../services/oauth/service.js');
    const { AccountUpdateConflictError } = await import('../../services/accountIdentityTransaction.js');
    const update = vi.spyOn(service, 'updateOauthConnectionProxySettings')
      .mockRejectedValueOnce(new AccountUpdateConflictError('账号身份已变更'));
    try {
      const result = await app.inject({
        method: 'POST', url: '/api/trpc/oauth.updateProxy', payload: { accountId: 42, expectedIdentityRevision: 1, useSystemProxy: true },
      });
      expect(result.statusCode).toBe(409);
      expect(result.json().error.data.code).toBe('CONFLICT');
    } finally {
      update.mockRestore();
    }
  });

  it('updates oauth account proxy settings without starting reauthorization and refreshes route coverage', async () => {
    config.systemProxyUrl = 'http://127.0.0.1:7890';
    fetchMock.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({
        models: [{ id: 'gpt-5.4' }],
      }),
      text: async () => JSON.stringify({ ok: true }),
    });

    const site = await db.insert(schema.sites).values({
      name: 'ChatGPT Codex OAuth',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'proxy-save@example.com',
      accessToken: 'oauth-access-token',
      apiToken: null,
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'proxy-save-account',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'codex',
          accountId: 'proxy-save-account',
          accountKey: 'proxy-save-account',
          email: 'proxy-save@example.com',
          planType: 'plus',
          refreshToken: 'oauth-refresh-token',
        },
      }),
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/oauth.updateProxy',
      payload: {
        accountId: account.id, expectedIdentityRevision: 1,
        proxyUrl: null,
        useSystemProxy: true,
      },
    });

    expect(response.statusCode).toBe(200);
    const body = response.json().result.data as Record<string, unknown>;
    expect(body).toMatchObject({
      modelRefresh: { status: 'success' },
    });
    expect(body).not.toHaveProperty('state');
    expect(body).not.toHaveProperty('authorizationUrl');

    const stored = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    expect(JSON.parse(stored?.extraConfig || '{}')).toMatchObject({
      useSystemProxy: true,
      proxyUrl: null,
    });

    const modelRows = await db.select().from(schema.modelAvailability).all();
    expect(modelRows).toEqual(expect.arrayContaining([
      expect.objectContaining({
        accountId: account.id,
        modelName: 'gpt-5.4',
        available: true,
      }),
    ]));

    const routeRows = await db.select().from(schema.routeChannels).all();
    expect(routeRows).toHaveLength(1);

    const connectionsResponse = await app.inject({
      method: 'GET',
      url: '/api/oauth/connections',
    });
    expect(connectionsResponse.statusCode).toBe(200);
    expect(connectionsResponse.json()).toMatchObject({
      items: [
        expect.objectContaining({
          accountId: account.id,
          useSystemProxy: true,
          routeChannelCount: 1,
        }),
      ],
    });
  });

  it('updates oauth account proxy settings without creating a new oauth session and rebuilds routes', async () => {
    config.systemProxyUrl = 'http://127.0.0.1:7890';
    fetchMock.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({
        models: [{ id: 'gpt-5.4' }],
      }),
      text: async () => JSON.stringify({ ok: true }),
    });

    const site = await db.insert(schema.sites).values({
      name: 'ChatGPT Codex OAuth',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'proxy-update@example.com',
      accessToken: 'oauth-access-token',
      apiToken: null,
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'chatgpt-proxy-update',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'codex',
          accountId: 'chatgpt-proxy-update',
          accountKey: 'chatgpt-proxy-update',
          email: 'proxy-update@example.com',
          refreshToken: 'oauth-refresh-token',
        },
      }),
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/oauth.updateProxy',
      payload: {
        accountId: account.id, expectedIdentityRevision: 1,
        proxyUrl: null,
        useSystemProxy: true,
      },
    });

    expect(response.statusCode).toBe(200);
    const body = response.json().result.data as Record<string, unknown>;
    expect(body).toMatchObject({
      modelRefresh: { status: 'success' },
      accountId: account.id,
      useSystemProxy: true,
      hasProxy: false,
    });
    expect(body).not.toHaveProperty('state');
    expect(body).not.toHaveProperty('authorizationUrl');

    const updated = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    expect(JSON.parse(updated?.extraConfig || '{}')).toMatchObject({
      useSystemProxy: true,
      proxyUrl: null,
      oauth: {
        email: 'proxy-update@example.com',
      },
    });

    const routes = await db.select().from(schema.tokenRoutes).all();
    const channels = await db.select().from(schema.routeChannels).all();
    expect(routes).toHaveLength(1);
    expect(channels).toHaveLength(1);
    expect(channels[0]).toMatchObject({
      accountId: account.id,
    });
  });

  it.each([
    ['令牌交换', 400, 'Codex 令牌交换失败（HTTP 400）'],
    ['令牌交换', 'timeout', 'Codex 令牌交换超时（12 秒），请检查此连接使用的代理'],
    ['模型目录', 401, 'Codex 模型目录鉴权失败（HTTP 401），请重新授权'],
    ['模型目录', 403, 'Codex 模型目录鉴权失败（HTTP 403），请检查账号权限'],
    ['模型目录', 200, 'Codex 模型目录返回异常，请稍后重试'],
    ['模型目录', 503, 'Codex 模型目录返回异常（HTTP 503），请稍后重试'],
    ['模型目录', 'timeout', '已获取 Codex 令牌，但读取模型超时（12 秒）。本次连接未保存，请检查此连接使用的代理后重新授权'],
    ['重新绑定', 'timeout', '已获取 Codex 令牌，但读取模型超时（12 秒）。原连接保持不变，请检查此连接使用的代理后重新授权'],
  ] as const)('%s 失败（%s）时回填和会话说明同一原因，首次授权不留下连接', async (stage, status, message) => {
    const requestStarted = createDeferred<void>();
    const lateResponse = createDeferred<Response>();
    const jwt = buildJwt({ 'https://api.openai.com/auth': { chatgpt_account_id: 'chatgpt-account-fail' } });
    let rebindId: number | undefined;
    if (stage === '重新绑定') {
      const site = await db.insert(schema.sites).values({
        name: 'fixture', url: 'https://chatgpt.com/backend-api/codex', platform: 'codex',
      }).returning().get();
      const account = await db.insert(schema.accounts).values({
        siteId: site.id, oauthProvider: 'codex', oauthAccountKey: 'chatgpt-account-fail', extraConfig: JSON.stringify({ oauth: { provider: 'codex', accountId: 'chatgpt-account-fail' } }), accessToken: 'old', status: 'active',
      }).returning().get();
      rebindId = account.id;
    }
    if (stage !== '令牌交换') {
      fetchMock.mockResolvedValueOnce(Response.json({
        access_token: 'fixture', refresh_token: 'refresh', id_token: jwt, expires_in: 3600,
      }));
    }
    if (status === 'timeout') {
      fetchMock.mockImplementationOnce(() => {
        requestStarted.resolve();
        return lateResponse.promise;
      });
    } else {
      fetchMock.mockResolvedValueOnce(new Response('private-upstream-body', { status }));
    }

    const startResponse = await app.inject({
      method: 'POST',
      url: rebindId ? `/api/oauth/connections/${rebindId}/sessions` : '/api/oauth/providers/codex/sessions',
      payload: rebindId ? { expectedIdentityRevision: 1 } : {},
      headers: {
        host: 'metapi.example',
        'x-forwarded-proto': 'https',
      },
    });
    const startBody = startResponse.json() as { sessionId: string; authorizationUrl: string };

    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    try {
      const callback = app.inject({
        method: 'POST',
        url: `/api/oauth/sessions/${startBody.sessionId}/callbacks`,
        payload: { callbackUrl: `http://localhost:1455/auth/callback?state=${new URL(startBody.authorizationUrl).searchParams.get('state')!}&code=fixture` },
      }).then((response) => response);
      if (status === 'timeout') {
        await requestStarted.promise;
        await vi.advanceTimersByTimeAsync(12_000);
        lateResponse.resolve(new Response(null, { status: 503 }));
      }
      const response = await callback;
      expect(response.statusCode).toBe(200);
      expect(response.json()).toMatchObject({ status: 'error', code: 'authorization_failed' });
      expect(response.body).not.toContain('private-upstream-body');
      const { getOauthSessionById } = await import('../../services/oauth/sessionStore.js');
      expect(getOauthSessionById(startBody.sessionId)?.error).toBe(message);
      if (status === 'timeout') expect(fetchMock.mock.lastCall?.[1].signal.aborted).toBe(true);
      expect(fetchMock).toHaveBeenCalledTimes(stage === '令牌交换' ? 1 : 2);
    } finally {
      vi.useRealTimers();
    }

    const sessionResponse = await app.inject({
      method: 'GET',
      url: `/api/oauth/sessions/${startBody.sessionId}`,
    });
    expect(sessionResponse.statusCode).toBe(200);
    expect(sessionResponse.json()).toMatchObject({
      provider: 'codex',
      status: 'error',
      code: 'authorization_failed',
    });

    const accounts = await db.select().from(schema.accounts).all();
    if (rebindId) {
      expect(accounts).toMatchObject([{ id: rebindId, accessToken: 'old', status: 'active' }]);
      return;
    }
    expect(accounts).toEqual([]);

    const connectionsResponse = await app.inject({
      method: 'GET',
      url: '/api/oauth/connections',
    });
    expect(connectionsResponse.statusCode).toBe(200);
    expect(connectionsResponse.json()).toMatchObject({
      items: [],
      total: 0,
      limit: 50,
      offset: 0,
    });
  });

  it('keeps the existing codex connection intact when a rebind callback fails model discovery', async () => {
    const originalJwt = buildJwt({
      email: 'codex-existing@example.com',
      'https://api.openai.com/auth': {
        chatgpt_account_id: 'chatgpt-account-existing',
        chatgpt_plan_type: 'team',
      },
    });
    const site = await db.insert(schema.sites).values({
      name: 'ChatGPT Codex OAuth',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
      status: 'active',
    }).returning().get();
    const existing = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'codex-existing@example.com',
      accessToken: 'stable-access-token',
      apiToken: null,
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'chatgpt-account-existing',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'codex',
          accountId: 'chatgpt-account-existing',
          accountKey: 'chatgpt-account-existing',
          email: 'codex-existing@example.com',
          planType: 'team',
          refreshToken: 'stable-refresh-token',
          idToken: originalJwt,
        },
      }),
    }).returning().get();
    await db.insert(schema.modelAvailability).values({ accountId: existing.id, modelName: 'existing', available: true }).run();
    const reboundJwt = buildJwt({
      email: 'codex-existing@example.com',
      'https://api.openai.com/auth': {
        chatgpt_account_id: 'chatgpt-account-existing',
        chatgpt_plan_type: 'plus',
      },
    });
    fetchMock
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          access_token: 'rebound-access-token',
          refresh_token: 'rebound-refresh-token',
          id_token: reboundJwt,
          expires_in: 3600,
          token_type: 'Bearer',
        }),
        text: async () => JSON.stringify({ ok: true }),
      })
      .mockResolvedValueOnce({
        ok: false,
        status: 403,
        json: async () => ({ error: 'forbidden' }),
        text: async () => 'forbidden',
      });

    const startResponse = await app.inject({
      method: 'POST',
      url: `/api/oauth/connections/${existing.id}/sessions`,
      headers: {
        host: 'metapi.example',
        'x-forwarded-proto': 'https',
      },
      payload: {
        expectedIdentityRevision: existing.identityRevision,
      },
    });
    const startBody = startResponse.json() as { sessionId: string; authorizationUrl: string };

    const callbackResponse = await app.inject({
      method: 'POST',
      url: `/api/oauth/sessions/${startBody.sessionId}/callbacks`,
      payload: {
        callbackUrl: `http://localhost:1455/auth/callback?state=${encodeURIComponent(new URL(startBody.authorizationUrl).searchParams.get('state')!)}&code=oauth-code-rebind-fail`,
      },
    });
    expect(callbackResponse.statusCode).toBe(200);
      expect(callbackResponse.json()).toMatchObject({ status: 'error', code: 'authorization_failed' });

    const stored = await db.select().from(schema.accounts).where(eq(schema.accounts.id, existing.id)).get();
    expect(stored).toMatchObject({
      id: existing.id,
      username: 'codex-existing@example.com',
      accessToken: 'stable-access-token',
      oauthAccountKey: 'chatgpt-account-existing',
    });
    expect(JSON.parse(stored?.extraConfig || '{}')).toMatchObject({
      oauth: {
        accountId: 'chatgpt-account-existing',
        refreshToken: 'stable-refresh-token',
        idToken: originalJwt,
      },
    });

    expect(await db.select().from(schema.modelAvailability).all()).toMatchObject([
      { accountId: existing.id, modelName: 'existing', available: true },
    ]);
    const accounts = await db.select().from(schema.accounts).all();
    expect(accounts).toHaveLength(1);
    expect(accounts[0]?.oauthAccountKey).toBe('chatgpt-account-existing');
  });

  it('keeps the existing codex account non-active while rebind model discovery is still pending', async () => {
    const originalJwt = buildJwt({
      email: 'codex-existing@example.com',
      'https://api.openai.com/auth': {
        chatgpt_account_id: 'chatgpt-account-existing',
        chatgpt_plan_type: 'team',
      },
    });
    const site = await db.insert(schema.sites).values({
      name: 'ChatGPT Codex OAuth',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
      status: 'active',
    }).returning().get();
    const existing = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'codex-existing@example.com',
      accessToken: 'stable-access-token',
      apiToken: null,
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'chatgpt-account-existing',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'codex',
          accountId: 'chatgpt-account-existing',
          accountKey: 'chatgpt-account-existing',
          email: 'codex-existing@example.com',
          planType: 'team',
          refreshToken: 'stable-refresh-token',
          idToken: originalJwt,
        },
      }),
    }).returning().get();
    const reboundJwt = buildJwt({
      email: 'codex-existing@example.com',
      'https://api.openai.com/auth': {
        chatgpt_account_id: 'chatgpt-account-existing',
        chatgpt_plan_type: 'plus',
      },
    });
    const discoveryGate = createDeferred<ResponseLike>();
    const discoveryStarted = createDeferred<void>();
    fetchMock
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          access_token: 'rebound-access-token',
          refresh_token: 'rebound-refresh-token',
          id_token: reboundJwt,
          expires_in: 3600,
          token_type: 'Bearer',
        }),
        text: async () => JSON.stringify({ ok: true }),
      })
      .mockImplementationOnce(() => { discoveryStarted.resolve(); return discoveryGate.promise; });

    const startResponse = await app.inject({
      method: 'POST',
      url: `/api/oauth/connections/${existing.id}/sessions`,
      headers: {
        host: 'metapi.example',
        'x-forwarded-proto': 'https',
      },
      payload: {
        expectedIdentityRevision: existing.identityRevision,
      },
    });
    const startBody = startResponse.json() as { sessionId: string; authorizationUrl: string };

    const callbackPromise = app.inject({
      method: 'POST',
      url: `/api/oauth/sessions/${startBody.sessionId}/callbacks`,
      payload: {
        callbackUrl: `http://localhost:1455/auth/callback?state=${encodeURIComponent(new URL(startBody.authorizationUrl).searchParams.get('state')!)}&code=oauth-code-rebind-pending`,
      },
    }).then(response => response);
    await discoveryStarted.promise;

    const pendingRow = await db.select().from(schema.accounts).where(eq(schema.accounts.id, existing.id)).get();
    expect(pendingRow?.status).toBe('disabled');

    discoveryGate.resolve({
      ok: true,
      status: 200,
      json: async () => ({
        models: [{ id: 'gpt-5.4' }],
      }),
      text: async () => JSON.stringify({ ok: true }),
    } as ResponseLike);

    const callbackResponse = await callbackPromise;
    expect(callbackResponse.statusCode).toBe(200);

    const stored = await db.select().from(schema.accounts).where(eq(schema.accounts.id, existing.id)).get();
    expect(stored).toMatchObject({
      id: existing.id,
      status: 'active',
      accessToken: 'rebound-access-token',
      oauthAccountKey: 'chatgpt-account-existing',
    });
  });

  it('rolls back a codex rebind when route rebuild fails after model discovery succeeds', async () => {
    const originalJwt = buildJwt({
      email: 'codex-existing@example.com',
      'https://api.openai.com/auth': {
        chatgpt_account_id: 'chatgpt-account-existing',
        chatgpt_plan_type: 'team',
      },
    });
    const site = await db.insert(schema.sites).values({
      name: 'ChatGPT Codex OAuth',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
      status: 'active',
    }).returning().get();
    const existing = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'codex-existing@example.com',
      accessToken: 'stable-access-token',
      apiToken: null,
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'chatgpt-account-existing',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'codex',
          accountId: 'chatgpt-account-existing',
          accountKey: 'chatgpt-account-existing',
          email: 'codex-existing@example.com',
          planType: 'team',
          refreshToken: 'stable-refresh-token',
          idToken: originalJwt,
        },
      }),
    }).returning().get();
    await db.insert(schema.modelAvailability).values([
      {
        accountId: existing.id,
        modelName: 'gpt-4.1',
        available: true,
        isManual: false,
      },
      {
        accountId: existing.id,
        modelName: 'manual-kept',
        available: true,
        isManual: true,
      },
    ]).run();

    const reboundJwt = buildJwt({
      email: 'codex-existing@example.com',
      'https://api.openai.com/auth': {
        chatgpt_account_id: 'chatgpt-account-existing',
        chatgpt_plan_type: 'plus',
      },
    });
    fetchMock
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          access_token: 'rebound-access-token',
          refresh_token: 'rebound-refresh-token',
          id_token: reboundJwt,
          expires_in: 3600,
          token_type: 'Bearer',
        }),
        text: async () => JSON.stringify({ ok: true }),
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          models: [{ id: 'gpt-5.4' }],
        }),
        text: async () => JSON.stringify({ ok: true }),
      });

    const routeRefreshWorkflow = await import('../../services/routeRefreshWorkflow.js');
    const rebuildSpy = vi.spyOn(routeRefreshWorkflow, 'rebuildRoutesOnly');
    rebuildSpy.mockImplementationOnce(async () => {
      throw new Error('route rebuild failed');
    });

    try {
      const startResponse = await app.inject({
        method: 'POST',
        url: `/api/oauth/connections/${existing.id}/sessions`,
        headers: {
          host: 'metapi.example',
          'x-forwarded-proto': 'https',
        },
        payload: {
          expectedIdentityRevision: existing.identityRevision,
        },
      });
      const startBody = startResponse.json() as { sessionId: string; authorizationUrl: string };

      const callbackResponse = await app.inject({
        method: 'POST',
        url: `/api/oauth/sessions/${startBody.sessionId}/callbacks`,
        payload: {
          callbackUrl: `http://localhost:1455/auth/callback?state=${encodeURIComponent(new URL(startBody.authorizationUrl).searchParams.get('state')!)}&code=oauth-code-rebind-route-rebuild-fail`,
        },
      });

      expect(callbackResponse.statusCode).toBe(200);
      expect(callbackResponse.json()).toMatchObject({ status: 'error', code: 'authorization_failed' });

      const stored = await db.select().from(schema.accounts).where(eq(schema.accounts.id, existing.id)).get();
      expect(stored).toMatchObject({
        id: existing.id,
        status: 'active',
        accessToken: 'stable-access-token',
        oauthAccountKey: 'chatgpt-account-existing',
      });
      expect(JSON.parse(stored?.extraConfig || '{}')).toMatchObject({
        oauth: {
          refreshToken: 'stable-refresh-token',
          idToken: originalJwt,
        },
      });
      const restoredModels = await db.select({
        modelName: schema.modelAvailability.modelName,
        isManual: schema.modelAvailability.isManual,
      }).from(schema.modelAvailability)
        .where(eq(schema.modelAvailability.accountId, existing.id))
        .all();
      expect(restoredModels).toEqual(expect.arrayContaining([
        expect.objectContaining({ modelName: 'gpt-4.1', isManual: false }),
        expect.objectContaining({ modelName: 'manual-kept', isManual: true }),
      ]));
    } finally {
      rebuildSpy.mockRestore();
    }
  });

  it('fails codex oauth onboarding when token exchange does not expose chatgpt_account_id', async () => {
    const jwt = buildJwt({
      email: 'codex-no-account@example.com',
      'https://api.openai.com/auth': {
        chatgpt_plan_type: 'plus',
      },
    });
    fetchMock.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({
        access_token: 'oauth-access-token',
        refresh_token: 'oauth-refresh-token',
        id_token: jwt,
        expires_in: 3600,
        token_type: 'Bearer',
      }),
      text: async () => JSON.stringify({ ok: true }),
    });

    const startResponse = await app.inject({
      method: 'POST',
      payload: {}, url: '/api/oauth/providers/codex/sessions',
      headers: {
        host: 'metapi.example',
        'x-forwarded-proto': 'https',
      },
    });
    const startBody = startResponse.json() as { sessionId: string; authorizationUrl: string };

    const callbackResponse = await app.inject({
      method: 'POST',
      url: `/api/oauth/sessions/${startBody.sessionId}/callbacks`,
      payload: {
        callbackUrl: `http://localhost:1455/auth/callback?state=${encodeURIComponent(new URL(startBody.authorizationUrl).searchParams.get('state')!)}&code=oauth-code-no-account-id`,
      },
    });
    expect(callbackResponse.statusCode).toBe(200);
    expect(callbackResponse.json()).toMatchObject({
      status: 'error', code: 'authorization_failed',
    });

    const accounts = await db.select().from(schema.accounts).all();
    expect(accounts).toEqual([]);
  });

  it('移除的上游不能启动授权', async () => {
    const response = await app.inject({ method: 'POST', url: '/api/oauth/providers/gemini-cli/sessions', payload: {} });
    expect(response.statusCode).toBe(404);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each(['gemini-cli', 'gemini'])('导入中包含不再支持的 %s 时先失败，不写入其他账号', async (type) => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/oauth.import',
      payload: {
        items: [
          { type: 'codex', email: 'fixture@example.test', access_token: 'fixture', disabled: true },
          { type, access_token: 'fixture' },
        ],
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().error.message).toContain('不支持的 OAuth 导入类型');
    expect(await db.select().from(schema.accounts).all()).toHaveLength(0);
    expect(await db.select().from(schema.sites).all()).toHaveLength(0);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('lists oauth connection health metadata and supports deleting the connection', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'ChatGPT Codex OAuth',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'codex-user@example.com',
      accessToken: 'oauth-access-token',
      apiToken: null,
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'chatgpt-account-123',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'codex',
          accountId: 'chatgpt-account-123',
          email: 'codex-user@example.com',
          planType: 'team',
          idToken: buildJwt({
            email: 'codex-user@example.com',
            'https://api.openai.com/auth': {
              chatgpt_account_id: 'chatgpt-account-123',
              chatgpt_plan_type: 'team',
              chatgpt_subscription_active_start: '2026-03-01T00:00:00.000Z',
              chatgpt_subscription_active_until: '2026-04-01T00:00:00.000Z',
            },
          }),
          quota: {
            status: 'supported',
            source: 'reverse_engineered',
            lastSyncAt: '2026-03-17T08:00:00.000Z',
            lastLimitResetAt: '2026-03-17T13:00:00.000Z',
            windows: {
              fiveHour: {
                supported: false,
                message: 'official 5h quota window is not exposed by current codex oauth artifacts',
              },
              sevenDay: {
                supported: false,
                message: 'official 7d quota window is not exposed by current codex oauth artifacts',
              },
            },
          },
          modelDiscoveryStatus: 'abnormal',
          lastModelSyncAt: '2026-03-17T08:00:00.000Z',
          lastModelSyncError: 'Codex 模型获取失败（HTTP 403: forbidden）',
        },
      }),
    }).returning().get();

    await db.insert(schema.modelAvailability).values({
      accountId: account.id,
      modelName: 'gpt-5.2-codex',
      available: true,
      checkedAt: '2026-03-17T08:00:00.000Z',
    }).run();

    const route = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-5.2-codex',
      enabled: true,
    }).returning().get();
    await db.insert(schema.routeChannels).values({
      routeId: route.id,
      accountId: account.id,
      tokenId: null,
      priority: 0,
      weight: 10,
      enabled: true,
      manualOverride: false,
    }).run();

    const listResponse = await app.inject({
      method: 'GET',
      url: '/api/oauth/connections',
    });

    expect(listResponse.statusCode).toBe(200);
    expect(listResponse.json()).toMatchObject({
      items: expect.arrayContaining([
        expect.objectContaining({
          accountId: account.id,
          provider: 'codex',
          email: 'codex-user@example.com',
          status: 'abnormal',
          quota: expect.objectContaining({
            status: 'supported',
            source: 'reverse_engineered',
            lastLimitResetAt: '2026-03-17T13:00:00.000Z',
            subscription: expect.objectContaining({
              planType: 'team',
              activeStart: '2026-03-01T00:00:00.000Z',
              activeUntil: '2026-04-01T00:00:00.000Z',
            }),
          }),
          routeChannelCount: 1,
          lastModelSyncAt: '2026-03-17T08:00:00.000Z',
          modelSyncFailed: true,
        }),
      ]),
      total: 1,
      limit: 50,
      offset: 0,
    });

    const deleteResponse = await app.inject({
      method: 'DELETE',
      payload: { expectedIdentityRevision: 1 }, url: `/api/oauth/connections/${account.id}`,
    });
    expect(deleteResponse.statusCode).toBe(204);
    expect(deleteResponse.body).toBe('');

    const accounts = await db.select().from(schema.accounts).all();
    expect(accounts).toEqual([]);
  });

  it('第 21 次删除在写入前限流，窗口结束后才删除；路由重建失败单独说明', async () => {
    const { account } = await seedActiveCodexConnection();
    const remove = (expectedIdentityRevision: number) => app.inject({
      method: 'DELETE', url: `/api/oauth/connections/${account.id}`, payload: { expectedIdentityRevision },
    });
    const routes = await import('../../services/routeRefreshWorkflow.js');
    const rebuild = vi.spyOn(routes, 'rebuildRoutesOnly').mockRejectedValueOnce(new Error('private details'));
    vi.useFakeTimers({ toFake: ['Date'] });
    try {
      for (let i = 0; i < 20; i++) expect((await remove(2)).statusCode).toBe(409);
      const blocked = await remove(1);
      expect(blocked.statusCode).toBe(429);
      expect(blocked.headers['retry-after']).toBe('60');
      expect(blocked.json()).toEqual({ error: '请求过于频繁，请稍后再试' });
      expect(await db.select().from(schema.accounts).get()).toMatchObject({ id: account.id });
      expect(rebuild).not.toHaveBeenCalled();
      vi.advanceTimersByTime(60_000);
      const result = await remove(1);
      expect(await db.select().from(schema.accounts).all()).toEqual([]);
      expect(rebuild).toHaveBeenCalledOnce();
      expect(result.statusCode).toBe(500);
      expect(result.json()).toEqual({
        code: 'OAUTH_DELETED_ROUTE_REBUILD_FAILED',
        message: '连接已删除，路由重建失败。请在「路由调度」核对合并路由，仅移除或替换确认不再需要的来源，再点「刷新模型并重新生成」',
      });
    } finally {
      vi.useRealTimers();
      rebuild.mockRestore();
    }
  });

  it('删除最后一个连接时若清理来源失败，管理端重新生成后仍需核对合并路由', async () => {
    const { account } = await seedActiveCodexConnection();
    await rebuildRoutesOnly();
    const source = await db.select().from(schema.tokenRoutes).get();
    const group = await db.insert(schema.tokenRoutes).values({
      modelPattern: 'merged', displayName: 'merged', routeMode: 'explicit_group',
    }).returning().get();
    await db.insert(schema.routeGroupSources).values({ groupRouteId: group.id, sourceRouteId: source.id }).run();

    await db.run(sql`CREATE TEMP TRIGGER stop_source_cleanup BEFORE DELETE ON token_routes
      BEGIN SELECT RAISE(ABORT, 'source cleanup failed'); END`);
    const result = await app.inject({
      method: 'DELETE', url: `/api/oauth/connections/${account.id}`, payload: { expectedIdentityRevision: 1 },
    }).finally(() => db.run(sql`DROP TRIGGER stop_source_cleanup`));
    expect(result.statusCode).toBe(500);
    expect(await db.select().from(schema.accounts).all()).toEqual([]);

    const { waitForBackgroundTaskCompletion } = await import('../../services/backgroundTaskService.js');
    const refresh = await app.inject({ method: 'POST', url: '/api/trpc/routes.refreshAndRebuild', payload: {} });
    expect(await waitForBackgroundTaskCompletion(refresh.json().result.data.taskId)).toMatchObject({ status: 'succeeded' });
    const list = await app.inject('/api/trpc/routes.list');
    expect(list.json().result.data).toContainEqual(expect.objectContaining({
      id: group.id, sourceRouteIds: [source.id], channels: [],
    }));
    expect(result.json()).toMatchObject({
      code: 'OAUTH_DELETED_ROUTE_REBUILD_FAILED', message: expect.stringContaining('核对合并路由'),
    });
  });

  it('refreshes oauth quota snapshots and marks unsupported providers explicitly', async () => {
    const codexSite = await db.insert(schema.sites).values({
      name: 'ChatGPT Codex OAuth',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
      status: 'active',
    }).returning().get();
    const antigravitySite = await db.insert(schema.sites).values({
      name: 'Antigravity OAuth',
      url: 'https://example.com/antigravity',
      platform: 'antigravity',
      status: 'active',
    }).returning().get();

    const codexAccount = await db.insert(schema.accounts).values({
      siteId: codexSite.id,
      username: 'codex-user@example.com',
      accessToken: 'oauth-access-token',
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'chatgpt-account-123',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'codex',
          accountId: 'chatgpt-account-123',
          email: 'codex-user@example.com',
          planType: 'plus',
          idToken: buildJwt({
            email: 'codex-user@example.com',
            'https://api.openai.com/auth': {
              chatgpt_account_id: 'chatgpt-account-123',
              chatgpt_plan_type: 'plus',
              chatgpt_subscription_active_start: '2026-03-01T00:00:00.000Z',
              chatgpt_subscription_active_until: '2026-04-01T00:00:00.000Z',
            },
          }),
        },
      }),
    }).returning().get();

    const antigravityAccount = await db.insert(schema.accounts).values({
      siteId: antigravitySite.id,
      username: 'ag-user@example.com',
      accessToken: 'oauth-access-token',
      status: 'active',
      oauthProvider: 'antigravity',
      oauthAccountKey: 'ag-account-123',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'antigravity',
          accountId: 'ag-account-123',
          email: 'ag-user@example.com',
          planType: 'pro',
        },
      }),
    }).returning().get();

    fetchMock.mockResolvedValueOnce(codexUsage(62, 14));

    const codexRefresh = await app.inject({
      method: 'POST',
      url: '/api/trpc/oauth.refreshQuota', payload: { accountIds: [codexAccount.id] },
    });
    expect(codexRefresh.statusCode).toBe(200);
    expect(codexRefresh.json().result.data.items[0]).toMatchObject({
      success: true,
      quota: expect.objectContaining({
        status: 'supported',
        source: 'official',

        subscription: expect.objectContaining({
          planType: 'plus',
          activeStart: '2026-03-01T00:00:00.000Z',
          activeUntil: '2026-04-01T00:00:00.000Z',
        }),
        windows: {
          fiveHour: expect.objectContaining({
            supported: true,
            used: 14,
            limit: 100,
            remaining: 86,
          }),
          sevenDay: expect.objectContaining({
            supported: true,
            used: 62,
            limit: 100,
            remaining: 38,
          }),
        },
      }),
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledWith(
      'https://chatgpt.com/backend-api/wham/usage',
      expect.objectContaining({
        method: 'GET',
        signal: expect.any(AbortSignal),
        headers: expect.objectContaining({
          Authorization: 'Bearer oauth-access-token',
          Originator: 'codex_cli_rs',
          'Chatgpt-Account-Id': 'chatgpt-account-123',
        }),
      }),
    );

    const antigravityRefresh = await app.inject({
      method: 'POST',
      url: '/api/trpc/oauth.refreshQuota', payload: { accountIds: [antigravityAccount.id] },
    });
    expect(antigravityRefresh.statusCode).toBe(200);
    expect(antigravityRefresh.json().result.data.items[0]).toMatchObject({
      success: true,
      quota: expect.objectContaining({
        status: 'unsupported',

      }),
    });
  });

  it('supports batch quota refresh for oauth connections', async () => {
    const codexSite = await db.insert(schema.sites).values({
      name: 'ChatGPT Codex OAuth',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
      status: 'active',
    }).returning().get();

    const firstAccount = await db.insert(schema.accounts).values({
      siteId: codexSite.id,
      username: 'codex-a@example.com',
      accessToken: 'oauth-access-token-a',
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'chatgpt-account-a',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'codex',
          accountId: 'chatgpt-account-a',
          email: 'codex-a@example.com',
          planType: 'plus',
          idToken: buildJwt({
            email: 'codex-a@example.com',
            'https://api.openai.com/auth': {
              chatgpt_account_id: 'chatgpt-account-a',
              chatgpt_plan_type: 'plus',
            },
          }),
        },
      }),
    }).returning().get();

    const secondAccount = await db.insert(schema.accounts).values({
      siteId: codexSite.id,
      username: 'codex-b@example.com',
      accessToken: 'oauth-access-token-b',
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'chatgpt-account-b',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'codex',
          accountId: 'chatgpt-account-b',
          email: 'codex-b@example.com',
          planType: 'team',
          idToken: buildJwt({
            email: 'codex-b@example.com',
            'https://api.openai.com/auth': {
              chatgpt_account_id: 'chatgpt-account-b',
              chatgpt_plan_type: 'team',
            },
          }),
        },
      }),
    }).returning().get();

    fetchMock
      .mockResolvedValueOnce(codexUsage(41, 9))
      .mockResolvedValueOnce(codexUsage(88, 27));

    const batchRefresh = await app.inject({
      method: 'POST',
      url: '/api/trpc/oauth.refreshQuota',
      payload: {
        accountIds: [firstAccount.id, secondAccount.id],
      },
    });

    expect(batchRefresh.statusCode).toBe(200);
    expect(batchRefresh.json().result.data).toMatchObject({
      success: true,
      refreshed: 2,
      failed: 0,
      items: expect.arrayContaining([
        expect.objectContaining({
          accountId: firstAccount.id,
          success: true,
          quota: expect.objectContaining({
            status: 'supported',
            windows: expect.objectContaining({
              fiveHour: expect.objectContaining({
                supported: true,
                used: 9,
                limit: 100,
              }),
              sevenDay: expect.objectContaining({
                supported: true,
                used: 41,
                limit: 100,
              }),
            }),
          }),
        }),
        expect.objectContaining({
          accountId: secondAccount.id,
          success: true,
          quota: expect.objectContaining({
            status: 'supported',
            windows: expect.objectContaining({
              fiveHour: expect.objectContaining({
                supported: true,
                used: 27,
                limit: 100,
              }),
              sevenDay: expect.objectContaining({
                supported: true,
                used: 88,
                limit: 100,
              }),
            }),
          }),
        }),
      ]),
    });
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(fetchMock.mock.calls[0]?.[1]).toMatchObject({
      signal: expect.any(AbortSignal),
    });
    expect(fetchMock.mock.calls[1]?.[1]).toMatchObject({
      signal: expect.any(AbortSignal),
    });
  });

  it('额度查询失败时批量结果按失败统计，不返回上游正文', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'fixture', url: 'https://chatgpt.com/backend-api/codex', platform: 'codex',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, accessToken: 'fixture', oauthProvider: 'codex', oauthAccountKey: 'fixture',
    }).returning().get();
    fetchMock.mockResolvedValueOnce(new Response('private-upstream-body', { status: 403 }));
    const response = await app.inject({
      method: 'POST', url: '/api/trpc/oauth.refreshQuota', payload: { accountIds: [account.id] },
    });
    expect(response.json().result.data).toMatchObject({
      success: false, refreshed: 0, failed: 1, items: [{ success: false, error: expect.stringContaining('HTTP 403') }],
    });
    expect(response.body).not.toContain('private-upstream-body');
  });

  it('rejects oversized oauth quota refresh batches before dispatching upstream work', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/oauth.refreshQuota',
      payload: {
        accountIds: Array.from({ length: 101 }, (_, index) => index + 1),
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json()).toMatchObject({
      error: { data: { code: 'BAD_REQUEST' } },
    });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('runs batch quota reads with bounded concurrency instead of fully serializing them', async () => {
    const codexSite = await db.insert(schema.sites).values({
      name: 'ChatGPT Codex OAuth',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
      status: 'active',
    }).returning().get();

    const firstAccount = await db.insert(schema.accounts).values({
      siteId: codexSite.id,
      username: 'codex-concurrency-a@example.com',
      accessToken: 'oauth-access-token-a',
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'chatgpt-concurrency-account-a',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'codex',
          accountId: 'chatgpt-concurrency-account-a',
          email: 'codex-concurrency-a@example.com',
          planType: 'plus',
        },
      }),
    }).returning().get();

    const secondAccount = await db.insert(schema.accounts).values({
      siteId: codexSite.id,
      username: 'codex-concurrency-b@example.com',
      accessToken: 'oauth-access-token-b',
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'chatgpt-concurrency-account-b',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'codex',
          accountId: 'chatgpt-concurrency-account-b',
          email: 'codex-concurrency-b@example.com',
          planType: 'plus',
        },
      }),
    }).returning().get();

    const firstRead = createDeferred<Response>();
    const secondRead = createDeferred<Response>();
    fetchMock
      .mockImplementationOnce(() => firstRead.promise)
      .mockImplementationOnce(() => secondRead.promise);

    const batchRefreshPromise = app.inject({
      method: 'POST',
      url: '/api/trpc/oauth.refreshQuota',
      payload: {
        accountIds: [firstAccount.id, secondAccount.id],
      },
    });

    await vi.waitFor(() => {
      expect(fetchMock).toHaveBeenCalledTimes(2);
    });

    firstRead.resolve(codexUsage(51, 11));
    secondRead.resolve(codexUsage(61, 19));

    const batchRefresh = await batchRefreshPromise;
    expect(batchRefresh.statusCode).toBe(200);
    expect(batchRefresh.json().result.data).toMatchObject({
      success: true,
      refreshed: 2,
      failed: 0,
    });
  });

  it.each([
    ['换新成功', 200, 200],
    ['新建连接补齐主体', 200, 200],
    ['换新失败', 400, null],
    ['无刷新令牌', null, null],
    ['换新后目录异常', 200, 503],
    ['换新后仍被拒绝', 200, 401],
    ['已有连接换新后目录异常', 200, 503],
  ] as const)('Codex 导入遇到 401 只换新一次（%s）', async (mode, tokenStatus, retryStatus) => {
    const existing = mode.startsWith('已有');
    if (existing) {
      const site = await db.insert(schema.sites).values({
        name: 'fixture', url: 'https://chatgpt.com/backend-api/codex', platform: 'codex',
      }).returning().get();
      const account = await db.insert(schema.accounts).values({
        siteId: site.id, username: 'original', status: 'disabled', accessToken: 'old',
        oauthProvider: 'codex', oauthAccountKey: 'subject',
        extraConfig: JSON.stringify({ oauth: { refreshToken: 'before', lastDiscoveredModels: ['old'] } }),
      }).returning().get();
      await db.insert(schema.modelAvailability).values({ accountId: account.id, modelName: 'old', available: true }).run();
    }
    fetchMock.mockResolvedValueOnce(new Response('denied', { status: 401 }));
    if (tokenStatus) fetchMock.mockResolvedValueOnce(tokenStatus === 200 ? Response.json({
      access_token: 'renewed', refresh_token: 'next', expires_in: 3600,
      id_token: buildJwt({ 'https://api.openai.com/auth': { chatgpt_account_id: 'subject' } }),
    }) : new Response('private-token-error', { status: tokenStatus }));
    if (retryStatus) fetchMock.mockResolvedValueOnce(retryStatus === 200
      ? Response.json({ models: [{ id: 'new' }] }) : new Response('private-upstream-body', { status: retryStatus }));
    const response = await app.inject({
      method: 'POST', url: '/api/trpc/oauth.import', payload: { data: {
        type: 'codex', account_id: mode === '新建连接补齐主体' ? undefined : 'subject',
        access_token: 'expired', refresh_token: tokenStatus ? 'before' : undefined,
      } },
    });
    expect(fetchMock.mock.calls.map(([, init]) => init.method)).toEqual(
      retryStatus ? ['GET', 'POST', 'GET'] : tokenStatus ? ['GET', 'POST'] : ['GET'],
    );
    expect(response.body).not.toContain('private-');
    const rows = await db.select().from(schema.accounts).all();
    if (!retryStatus) {
      expect(response.statusCode).toBe(500);
      expect(rows).toEqual([]);
      return;
    }
    expect(fetchMock.mock.calls[2][1].headers.Authorization).toBe('Bearer renewed');
    expect(rows).toMatchObject([{
      status: retryStatus === 200 ? 'active' : 'disabled', accessToken: 'renewed', oauthAccountKey: 'subject',
    }]);
    const stored = JSON.parse(rows[0]!.extraConfig!);
    expect(stored.oauth.refreshToken).toBe('next');
    const models = await db.select().from(schema.modelAvailability).all();
    if (retryStatus === 200) {
      expect(response.statusCode).toBe(200);
      expect(models).toMatchObject([{ modelName: 'new', available: true }]);
    } else {
      expect(response.statusCode).toBe(500);
      expect(response.json().error.message).toContain('已保存换新后的凭据');
      expect(response.json().error.message).toContain(`HTTP ${retryStatus}`);
      if (existing) {
        expect(rows[0]!.username).toBe('original');
        expect(stored.oauth.lastDiscoveredModels).toEqual(['old']);
        expect(models).toMatchObject([{ modelName: 'old', available: true }]);
      } else {
        expect(response.json().error.message).toContain('已停用');
        expect(models).toEqual([]);
      }
    }
  });

  it.each([
    ['仅邮箱，换新邮箱大小写不同', 'USER@example.test', 200],
    ['仅邮箱，换新不含邮箱且目录失败', undefined, 503],
    ['仅邮箱，换新邮箱不同', 'other@example.test', null],
    ['连接键与账号 ID 不同', undefined, 200],
  ] as const)('Codex 导入换新按实际账号核对主体（%s）', async (mode, email, retryStatus) => {
    const explicit = mode === '连接键与账号 ID 不同';
    const data = {
      type: 'codex', access_token: 'expired', refresh_token: 'before',
      ...(explicit ? { account_key: 'connection', account_id: 'acct_verified' } : { email: 'user@example.test' }),
    };
    if (explicit) {
      const disabled = await app.inject({
        method: 'POST', url: '/api/trpc/oauth.import', payload: { data: { ...data, disabled: true } },
      });
      expect(disabled.statusCode).toBe(200);
    }
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 401 }))
      .mockResolvedValueOnce(Response.json({
        access_token: 'renewed', refresh_token: 'next', expires_in: 3600,
        id_token: buildJwt({ email, 'https://api.openai.com/auth': { chatgpt_account_id: 'acct_verified' } }),
      }));
    if (retryStatus) fetchMock.mockResolvedValueOnce(Response.json({ models: [{ id: 'new' }] }, { status: retryStatus }));
    const response = await app.inject({ method: 'POST', url: '/api/trpc/oauth.import', payload: { data } });
    const rows = await db.select().from(schema.accounts).all();
    if (!retryStatus) {
      expect(response.statusCode).toBe(400);
      expect(response.json().error.message).toContain('Codex 账号与目标连接不一致');
      expect(fetchMock).toHaveBeenCalledTimes(2);
      expect(rows).toEqual([]);
      return;
    }
    expect(response.statusCode).toBe(retryStatus === 200 ? 200 : 500);
    if (explicit) expect(fetchMock.mock.calls[0][1].headers['Chatgpt-Account-Id']).toBe('acct_verified');
    expect(fetchMock.mock.calls[2][1].headers['Chatgpt-Account-Id']).toBe('acct_verified');
    expect(rows).toMatchObject([{
      status: retryStatus === 200 ? 'active' : 'disabled', accessToken: 'renewed',
      oauthAccountKey: explicit ? 'connection' : 'acct_verified',
    }]);
    const { getOauthInfoFromAccount } = await import('../../services/oauth/oauthAccount.js');
    expect(getOauthInfoFromAccount(rows[0])).toMatchObject({ accountId: 'acct_verified', refreshToken: 'next' });
  });

  async function seedActiveCodexConnection() {
    const site = await db.insert(schema.sites).values({
      name: 'fixture', url: 'https://chatgpt.com/backend-api/codex', platform: 'codex',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, username: 'original', status: 'active', accessToken: 'old',
      oauthProvider: 'codex', oauthAccountKey: 'subject', checkinEnabled: false,
      extraConfig: JSON.stringify({
        proxyUrl: 'http://127.0.0.1:8080',
        oauth: { refreshToken: 'original-refresh', idToken: 'original-id', lastDiscoveredModels: ['old'] },
      }),
    }).returning().get();
    const model = await db.insert(schema.modelAvailability).values({
      accountId: account.id, modelName: 'old', available: true,
    }).returning().get();
    return { account, model };
  }

  const importExpiredCodex = () => app.inject({
    method: 'POST', url: '/api/trpc/oauth.import', payload: { proxyUrl: null, data: {
      type: 'codex', account_id: 'subject', access_token: 'expired', refresh_token: 'imported',
    } },
  });

  const renewedCodex = (accessToken = 'renewed', accountId = 'subject') => Response.json({
    access_token: accessToken, refresh_token: 'next', expires_in: 3600,
    id_token: buildJwt({ 'https://api.openai.com/auth': { chatgpt_account_id: accountId } }),
  });

  const importReplacement = (accessToken = 'replacement', refreshToken = 'replacement-refresh') => app.inject({
    method: 'POST', url: '/api/trpc/oauth.import', payload: { data: {
      type: 'codex', account_id: 'subject', access_token: accessToken, refresh_token: refreshToken,
    } },
  }).then((response) => response);

  it.each(['换新', '重新导入'])('旧版 Codex 自定义连接键按 idToken 中的账号 ID %s', async (operation) => {
    const { account } = await seedActiveCodexConnection();
    const idToken = buildJwt({ 'https://api.openai.com/auth': { chatgpt_account_id: 'subject' } });
    await db.update(schema.accounts).set({
      oauthAccountKey: 'alias', extraConfig: JSON.stringify({ oauth: { idToken, refreshToken: 'before' } }),
    }).where(eq(schema.accounts.id, account.id)).run();
    const reimport = (accountId: string) => app.inject({
      method: 'POST', url: '/api/trpc/oauth.import', payload: { data: {
        type: 'codex', account_key: 'alias', account_id: accountId, access_token: 'renewed', refresh_token: 'next',
      } },
    });
    expect((await reimport('other')).statusCode).toBe(400);
    expect(fetchMock).not.toHaveBeenCalled();
    if (operation === '换新') {
      fetchMock.mockResolvedValueOnce(new Response(null, { status: 401 }))
        .mockResolvedValueOnce(renewedCodex()).mockResolvedValueOnce(codexUsage(41, 9));
      const response = await app.inject({
        method: 'POST', url: '/api/trpc/oauth.refreshQuota', payload: { accountIds: [account.id] },
      });
      expect(response.json().result.data.items[0].quota.status).toBe('supported');
    } else {
      fetchMock.mockResolvedValueOnce(Response.json({ models: [{ id: 'new' }] }));
      expect((await reimport('subject')).statusCode).toBe(200);
    }
    expect(fetchMock.mock.calls[0][1].headers['Chatgpt-Account-Id']).toBe('subject');
    const rows = await db.select().from(schema.accounts).all();
    expect(rows).toMatchObject([{ id: account.id, oauthAccountKey: 'alias', accessToken: 'renewed' }]);
    expect(JSON.parse(rows[0]!.extraConfig!).oauth).toMatchObject({ accountId: 'subject', refreshToken: 'next' });
  });

  it.each([
    ['单条', 'enable', 503], ['批量', 'enable', 503],
    ['单条', 'disable', 200], ['批量', 'disable', 200],
    ['单条', 'disable', 503], ['批量', 'disable', 503],
  ] as const)('Codex 导入验证中处理%s %s（目录返回 %s）', async (mode, action, status) => {
    const { account, model } = await seedActiveCodexConnection();
    const started = createDeferred<void>();
    const catalog = createDeferred<Response>();
    fetchMock.mockImplementationOnce(() => { started.resolve(); return catalog.promise; });
    const importing = importExpiredCodex().then((response) => response);
    await started.promise;
    const changeStatus = (next: 'enable' | 'disable') => mode === '批量'
      ? app.inject({ method: 'POST', url: '/api/trpc/accounts.batch', payload: { ids: [account.id], action: next } })
      : app.inject({ method: 'POST', url: '/api/trpc/accounts.edit', payload: { id: account.id, expectedIdentityRevision: account.identityRevision + 1, status: next === 'enable' ? 'active' : 'disabled' } });
    const enable = action === 'enable';
    const result = await changeStatus(action);
    const read = () => db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    const staged = await read();
    const success = status === 200;
    catalog.resolve(Response.json({ models: [{ id: 'new' }] }, { status }));
    const completed = await importing;
    const message = 'OAuth 授权或导入尚未完成，请稍后刷新连接列表再操作';
    if (mode === '批量') {
      expect(result.json().result.data.items).toMatchObject([
        enable ? { id: account.id, write: 'failed', reason: message } : { id: account.id, write: 'unchanged' },
      ]);
    } else {
      expect(result.statusCode).toBe(enable ? 409 : 200);
      if (enable) expect(result.json().error.data.code).toBe('CONFLICT');
    }
    expect(staged).toMatchObject({ status: 'disabled', accessToken: 'expired' });
    expect(completed.statusCode).toBe(success ? 200 : 500);
    const saved = await read();
    expect(saved).toMatchObject({ status: enable ? 'active' : 'disabled', accessToken: success ? 'expired' : 'old' });
    if (success) {
      expect(await db.select().from(schema.modelAvailability).all()).toMatchObject([{ modelName: 'new', available: true }]);
      expect(await db.select().from(schema.routeChannels).all()).toEqual([]);
      expect((await changeStatus('enable')).statusCode).toBe(200);
      expect((await read()).status).toBe('active');
      expect(await db.select().from(schema.routeChannels).all()).toMatchObject([{ accountId: account.id }]);
    } else {
      expect(saved.extraConfig).toBe(account.extraConfig);
      expect(await db.select().from(schema.modelAvailability).all()).toEqual([model]);
    }
  });

  it.each(['导入失败', '导入成功', '换新主体不符'])('不同凭据导入暂存后收到旧代次额度换新，只在匹配的回滚中保留新凭据（%s）', async (mode) => {
    const { account, model } = await seedActiveCodexConnection();
    const exchanging = createDeferred<void>();
    const exchange = createDeferred<Response>();
    const discovering = createDeferred<void>();
    const catalog = createDeferred<Response>();
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 401 }))
      .mockImplementationOnce(() => { exchanging.resolve(); return exchange.promise; })
      .mockImplementationOnce(() => { discovering.resolve(); return catalog.promise; });
    const quota = app.inject({
      method: 'POST', url: '/api/trpc/oauth.refreshQuota', payload: { accountIds: [account.id] },
    }).then((response) => response);
    await exchanging.promise;
    const importing = importReplacement();
    await discovering.promise;
    const mismatch = mode === '换新主体不符';
    exchange.resolve(mismatch ? renewedCodex('other', 'other') : renewedCodex());
    await quota;
    const read = () => db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    const staged = await read();
    const success = mode === '导入成功';
    catalog.resolve(success ? Response.json({ models: [{ id: 'new' }] }) : new Response(null, { status: 503 }));
    expect((await importing).statusCode).toBe(success ? 200 : 500);
    expect(staged).toMatchObject({ status: 'disabled', identityRevision: account.identityRevision + 1, accessToken: 'replacement' });
    expect(JSON.parse(staged.extraConfig).oauth.refreshToken).toBe('replacement-refresh');
    expect(fetchMock.mock.calls.map(([, init]) => init.method)).toEqual(['GET', 'POST', 'GET']);
    const saved = await read();
    expect(saved).toMatchObject({ status: 'active', accessToken: success ? 'replacement' : mismatch ? 'old' : 'renewed' });
    expect(JSON.parse(saved.extraConfig)).toMatchObject({
      proxyUrl: 'http://127.0.0.1:8080',
      oauth: {
        refreshToken: success ? 'replacement-refresh' : mismatch ? 'original-refresh' : 'next',
        lastDiscoveredModels: [success ? 'new' : 'old'],
      },
    });
    if (!success) expect(await db.select().from(schema.modelAvailability).all()).toEqual([model]);
  });

  it.each(['恢复原连接', '再次导入新凭据', '再次导入原凭据', '换新主体不符'])('替换导入回滚完成后收到旧代次额度换新（%s）', async (mode) => {
    const { account, model } = await seedActiveCodexConnection();
    const read = () => db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    const exchanging = createDeferred<void>();
    const exchange = createDeferred<Response>();
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 401 }))
      .mockImplementationOnce(() => { exchanging.resolve(); return exchange.promise; })
      .mockResolvedValueOnce(new Response(null, { status: 503 }));
    const quota = app.inject({
      method: 'POST', url: '/api/trpc/oauth.refreshQuota', payload: { accountIds: [account.id] },
    }).then((response) => response);
    await exchanging.promise;
    expect((await importReplacement()).statusCode).toBe(500);
    const restored = await read();
    expect(restored).toMatchObject({ identityRevision: account.identityRevision + 2, status: 'active', accessToken: 'old' });
    expect(JSON.parse(restored.extraConfig).oauth.refreshToken).toBe('original-refresh');

    if (mode === '再次导入新凭据' || mode === '再次导入原凭据') {
      fetchMock.mockResolvedValueOnce(Response.json({ models: [{ id: 'new' }] }));
      const replacement = mode === '再次导入新凭据';
      const result = replacement ? await importReplacement() : await importReplacement('old', 'original-refresh');
      expect(result.statusCode).toBe(200);
      expect(await read()).toMatchObject({
        identityRevision: restored.identityRevision + Number(replacement), accessToken: replacement ? 'replacement' : 'old',
      });
    }
    const before = await read();
    fetchMock.mockResolvedValueOnce(codexUsage(41, 9));
    exchange.resolve(mode === '换新主体不符' ? renewedCodex('other', 'other') : renewedCodex());
    const response = await quota;
    expect(fetchMock.mock.calls.filter(([, init]) => init.method === 'POST')).toHaveLength(1);
    const saved = await read();
    if (mode !== '恢复原连接') {
      expect(response.json().result.data.items[0].success).toBe(false);
      expect(saved).toEqual(before);
      return;
    }
    expect(saved).toMatchObject({ status: 'active', identityRevision: restored.identityRevision, accessToken: 'renewed' });
    expect(JSON.parse(saved.extraConfig)).toMatchObject({
      proxyUrl: 'http://127.0.0.1:8080', oauth: { refreshToken: 'next', lastDiscoveredModels: ['old'] },
    });
    expect(await db.select().from(schema.modelAvailability).all()).toEqual([model]);
    expect(response.json().result.data.items[0].quota.status).toBe('supported');
    expect(fetchMock.mock.calls.at(-1)?.[1].headers.Authorization).toBe('Bearer renewed');
  });

  it.each(['激活', '回滚', '仅刷新令牌变化', '再次导入失败'])('额度换新在同凭据导入等待目录时提交，保留新凭据（%s）', async (mode) => {
    const { account, model } = await seedActiveCodexConnection();
    const read = () => db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    const exchanging = createDeferred<void>();
    const exchange = createDeferred<Response>();
    const discovering = createDeferred<void>();
    const catalog = createDeferred<Response>();
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 401 }))
      .mockImplementationOnce(() => { exchanging.resolve(); return exchange.promise; })
      .mockImplementationOnce(() => { discovering.resolve(); return catalog.promise; })
      .mockResolvedValueOnce(codexUsage(41, 9))
      .mockResolvedValueOnce(new Response(null, { status: 503 }));
    const quota = app.inject({
      method: 'POST', url: '/api/trpc/oauth.refreshQuota', payload: { accountIds: [account.id] },
    }).then((response) => response);
    await exchanging.promise;
    const first = app.inject({
      method: 'POST', url: '/api/trpc/oauth.import', payload: { proxyUrl: null, data: {
        type: 'codex', account_id: 'subject', access_token: 'old', refresh_token: 'original-refresh', email: 'new@example.test',
      } },
    }).then((response) => response);
    await discovering.promise;
    const accessToken = mode === '仅刷新令牌变化' ? 'old' : 'renewed';
    exchange.resolve(renewedCodex(accessToken));
    const quotaResult = await quota;
    const staged = await read();
    const second = mode === '再次导入失败' ? importReplacement() : undefined;
    if (second) await vi.waitFor(async () => expect((await read()).accessToken).toBe('replacement'));
    const success = mode === '激活';
    catalog.resolve(success ? Response.json({ models: [{ id: 'new' }] }) : new Response(null, { status: 503 }));
    const firstResult = await first;
    const result = second ? await second : firstResult;
    expect(quotaResult.statusCode).toBe(200);
    expect(staged).toMatchObject({ status: 'disabled', accessToken, identityRevision: account.identityRevision });
    expect(JSON.parse(staged.extraConfig).oauth.refreshToken).toBe('next');
    if (second) expect(firstResult.statusCode).toBe(409);
    expect(result.statusCode).toBe(success ? 200 : 500);
    const saved = await read();
    expect(saved).toMatchObject({ status: 'active', username: success ? 'new@example.test' : 'original', accessToken });
    expect(JSON.parse(saved.extraConfig)).toMatchObject({
      ...(!success && { proxyUrl: 'http://127.0.0.1:8080' }),
      oauth: { refreshToken: 'next', lastDiscoveredModels: [success ? 'new' : 'old'] },
    });
    if (!success) expect(await db.select().from(schema.modelAvailability).all()).toEqual([model]);
    expect(fetchMock.mock.calls.filter(([, init]) => init.method === 'POST')).toHaveLength(1);
  });

  it.each(['已有连接换新', '新建连接换新', '已有连接未换新'])('不同凭据的第二次导入失败时保留已提交的换新（%s）', async (mode) => {
    const created = mode === '新建连接换新';
    const renewed = mode !== '已有连接未换新';
    const original = created ? null : await seedActiveCodexConnection();
    const discovering = createDeferred<void>();
    const catalog = createDeferred<Response>();
    if (renewed) fetchMock.mockResolvedValueOnce(new Response(null, { status: 401 })).mockResolvedValueOnce(renewedCodex());
    fetchMock.mockImplementationOnce(() => { discovering.resolve(); return catalog.promise; })
      .mockResolvedValueOnce(new Response(null, { status: 503 }));
    const first = importExpiredCodex().then((response) => response);
    await discovering.promise;
    const second = importReplacement();
    await vi.waitFor(async () => expect(await db.select().from(schema.accounts).all()).toMatchObject([{ accessToken: 'replacement' }]));
    catalog.resolve(Response.json({ models: [{ id: 'late' }] }));
    expect((await first).statusCode).toBe(409);
    expect((await second).statusCode).toBe(500);
    const rows = await db.select().from(schema.accounts).all();
    expect(rows).toMatchObject([{
      status: created ? 'disabled' : 'active', accessToken: renewed ? 'renewed' : 'old', oauthAccountKey: 'subject',
      ...(original && { id: original.account.id, username: 'original' }),
    }]);
    expect(JSON.parse(rows[0]!.extraConfig!)).toMatchObject({
      ...(original && { proxyUrl: 'http://127.0.0.1:8080' }),
      oauth: { refreshToken: renewed ? 'next' : 'original-refresh', ...(renewed && { tokenExpiresAt: expect.any(Number) }) },
    });
    expect(await db.select().from(schema.modelAvailability).all()).toEqual(original ? [original.model] : []);
  });

  it.each(['同一连接键的不同账号', '占位邮箱不符', '同邮箱补齐账号'])('原生导入核对 Codex 主体（%s）', async (mode) => {
    const { account, model } = await seedActiveCodexConnection();
    const alias = mode === '同一连接键的不同账号';
    const allowed = mode === '同邮箱补齐账号';
    const key = alias ? 'alias-1' : 'user@example.test';
    const before = await db.update(schema.accounts).set({
      oauthAccountKey: key,
      extraConfig: JSON.stringify({ oauth: { email: 'user@example.test', ...(alias && { accountId: 'acct-A' }) } }),
    }).where(eq(schema.accounts.id, account.id)).returning().get();
    const token = await db.insert(schema.accountTokens).values({
      accountId: account.id, name: 'selected', token: 'fixture', enabled: true, accountIdentityRevision: account.identityRevision,
    }).returning().get();
    fetchMock.mockResolvedValueOnce(Response.json({ models: [{ id: 'new' }] }));
    const result = await app.inject({
      method: 'POST', url: '/api/trpc/oauth.import', payload: { data: {
        type: 'codex', access_token: 'valid', refresh_token: 'replacement', account_id: 'acct-B',
        ...(!allowed && { account_key: key }), email: mode === '占位邮箱不符' ? 'other@example.test' : 'USER@example.test',
      } },
    });
    const accounts = await db.select().from(schema.accounts).all();
    const tokens = await db.select().from(schema.accountTokens).all();
    if (allowed) {
      expect(result.statusCode).toBe(200);
      expect(accounts).toMatchObject([{ id: account.id, oauthAccountKey: 'acct-B', status: 'active' }]);
      expect(tokens).toMatchObject([{ id: token.id, enabled: true, accountIdentityRevision: accounts[0]!.identityRevision }]);
      return;
    }
    expect(result.statusCode).toBe(400);
    expect(result.json().error.message).toContain('Codex 账号与当前连接不一致');
    expect(fetchMock).not.toHaveBeenCalled();
    expect(accounts).toEqual([before]);
    expect(tokens).toEqual([token]);
    expect(await db.select().from(schema.modelAvailability).all()).toEqual([model]);
  });

  it.each(['禁用不可用模型', '探测期间身份变化'])('Codex 导入在连接激活和路由重建后执行探测（%s）', async (mode) => {
    const { account } = await seedActiveCodexConnection();
    await db.update(schema.sites).set({ postRefreshProbeEnabled: true, postRefreshProbeScope: 'all' })
      .where(eq(schema.sites.id, account.siteId)).run();
    fetchMock.mockResolvedValueOnce(Response.json({ models: [{ id: 'gpt-5' }, { id: 'gpt-5-mini' }] }));
    const changed = mode === '探测期间身份变化';
    const read = () => db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    const routes = () => db.select().from(schema.tokenRoutes).where(eq(schema.tokenRoutes.modelPattern, 'gpt-5-mini')).all();
    const observations: unknown[] = [];
    const runtime = await import('../../services/runtimeModelProbe.js');
    const probe = vi.spyOn(runtime, 'probeRuntimeModel').mockImplementation(async (input) => {
      observations.push([input.account.status, (await read()).status, (await routes()).length]);
      const unsupported = input.modelName === 'gpt-5-mini';
      if (changed && unsupported) {
        await db.update(schema.accounts).set({ identityRevision: input.account.identityRevision + 1, accessToken: 'replacement' })
          .where(eq(schema.accounts.id, account.id)).run();
      }
      return { status: unsupported ? 'unsupported' : 'supported', latencyMs: 5, reason: 'fixture' };
    });
    try {
      const response = await importExpiredCodex();
      expect(response.statusCode).toBe(200);
      expect(observations).toEqual([['active', 'active', 1], ['active', 'active', 1]]);
      expect(await read()).toMatchObject({ status: 'active', accessToken: changed ? 'replacement' : 'expired' });
      expect(await db.select().from(schema.siteDisabledModels).all()).toMatchObject(changed ? [] : [{ modelName: 'gpt-5-mini' }]);
      expect(await db.select().from(schema.modelAvailability).where(eq(schema.modelAvailability.modelName, 'gpt-5-mini')).get())
        .toMatchObject({ available: changed });
      await vi.waitFor(async () => expect(await routes()).toHaveLength(changed ? 1 : 0));
    } finally {
      probe.mockRestore();
    }
  });

  it.each(['再次导入', '刷新模型', '目录事务回滚'])('同凭据%s后，只有当前目录的探测可禁用模型和改写连接健康', async (action) => {
    const { account } = await seedActiveCodexConnection();
    await db.update(schema.sites).set({ postRefreshProbeEnabled: true })
      .where(eq(schema.sites.id, account.siteId)).run();
    fetchMock.mockImplementation(async () => Response.json({ models: [{ id: 'gpt-5' }] }));
    const started = createDeferred<void>();
    const finish = createDeferred<void>();
    const runtime = await import('../../services/runtimeModelProbe.js');
    const probe = vi.spyOn(runtime, 'probeRuntimeModel').mockImplementationOnce(async () => {
      started.resolve();
      await finish.promise;
      return { status: 'unsupported', latencyMs: 5, reason: 'fixture' };
    }).mockResolvedValue({ status: 'supported', latencyMs: 5, reason: 'fixture' });
    try {
      const first = importReplacement();
      await started.promise;
      const rolledBack = action === '目录事务回滚';
      if (action === '再次导入') {
        expect((await importReplacement()).statusCode).toBe(200);
      } else {
        const { refreshModelsForAccount } = await import('../../services/modelService.js');
        if (rolledBack) {
          fetchMock.mockResolvedValueOnce(Response.json({ models: [{ id: 'new' }] }));
          await db.run(sql`CREATE TRIGGER reject_catalog BEFORE UPDATE OF extra_config ON accounts
            WHEN json_extract(NEW.extra_config, '$.oauth.lastDiscoveredModels[0]') = 'new'
            BEGIN SELECT RAISE(ABORT, 'injected failure'); END`);
          try {
            expect(await refreshModelsForAccount(account.id)).toMatchObject({
              status: 'failed', errorMessage: '保存 Codex 模型目录失败，原有模型保持不变',
            });
          } finally {
            await db.run(sql`DROP TRIGGER reject_catalog`);
          }
        } else {
          expect((await refreshModelsForAccount(account.id)).status).toBe('success');
        }
      }
      finish.resolve();
      expect((await first).statusCode).toBe(200);
      expect(probe).toHaveBeenCalledTimes(rolledBack ? 1 : 2);
      const saved = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
      expect(saved.identityRevision).toBe(account.identityRevision + 1);
      expect(JSON.parse(saved.extraConfig).runtimeHealth.state).toBe(rolledBack ? 'unhealthy' : 'healthy');
      expect(await db.select().from(schema.siteDisabledModels).all()).toMatchObject(rolledBack ? [{ modelName: 'gpt-5' }] : []);
      expect(await db.select().from(schema.modelAvailability).all()).toMatchObject([{ modelName: 'gpt-5', available: !rolledBack }]);
      if (rolledBack) await vi.waitFor(async () => expect(await db.select().from(schema.routeChannels).all()).toEqual([]));
    } finally {
      finish.resolve();
      probe.mockRestore();
    }
  });

  it.each(['令牌请求', '令牌响应体', '换新后目录'])('已有 Codex 连接导入时%s超时，按凭据是否已提交恢复连接', async (stage) => {
    const { account, model } = await seedActiveCodexConnection();
    const renewed = stage === '换新后目录';
    const started = createDeferred<AbortSignal>();
    const headers = createDeferred<Response>();
    const body = createDeferred<unknown>();
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 401 }));
    if (renewed) {
      fetchMock.mockResolvedValueOnce(Response.json({
        access_token: 'renewed', refresh_token: 'next', expires_in: 3600,
        id_token: buildJwt({ 'https://api.openai.com/auth': { chatgpt_account_id: 'subject' } }),
      }));
    }
    fetchMock.mockImplementationOnce((_, init) => {
      started.resolve(init.signal);
      return headers.promise;
    });
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    try {
      const pending = importExpiredCodex().then((response) => response);
      const signal = await started.promise;
      await vi.advanceTimersByTimeAsync(5_000);
      if (stage === '令牌响应体') {
        const response = Response.json({});
        vi.spyOn(response, 'json').mockReturnValueOnce(body.promise);
        headers.resolve(response);
      }
      await vi.advanceTimersByTimeAsync(7_000);
      headers.resolve(new Response(null, { status: 503 }));
      body.resolve(null);
      const response = await pending;
      expect(signal?.aborted).toBe(true);
      expect(response.statusCode).toBe(500);
      expect(fetchMock).toHaveBeenCalledTimes(renewed ? 3 : 2);
      const saved = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
      if (renewed) {
        expect(response.json().error.message).toContain('读取 Codex 模型超时');
        expect(response.json().error.message).toContain('已保存换新后的凭据');
        expect(saved).toMatchObject({ status: 'active', accessToken: 'renewed', username: 'original' });
        expect(JSON.parse(saved.extraConfig)).toMatchObject({
          proxyUrl: 'http://127.0.0.1:8080', oauth: { refreshToken: 'next', lastDiscoveredModels: ['old'] },
        });
      } else {
        expect(response.json().error.message).toBe('Codex 令牌交换超时（12 秒），请检查此连接使用的代理');
        expect(saved).toEqual({ ...account, identityRevision: expect.any(Number) });
      }
      expect(await db.select().from(schema.modelAvailability).all()).toEqual([model]);
    } finally {
      vi.useRealTimers();
    }
  });

  it.each([200, 401, 503])('较晚的同凭据停用导入不被较早的导入覆盖（目录返回 %s）', async (status) => {
    const { account, model } = await seedActiveCodexConnection();
    const token = await db.insert(schema.accountTokens).values({
      accountId: account.id, name: 'selected', token: 'fixture', enabled: true,
    }).returning().get();
    const started = createDeferred<void>();
    const catalog = createDeferred<Response>();
    fetchMock.mockImplementationOnce(() => { started.resolve(); return catalog.promise; });
    const first = importExpiredCodex().then((response) => response);
    await started.promise;
    const second = await app.inject({
      method: 'POST', url: '/api/trpc/oauth.import', payload: { data: {
        type: 'codex', account_id: 'subject', access_token: 'expired', refresh_token: 'imported',
        disabled: true, email: 'later@example.test',
      } },
    });
    const read = () => db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    const latest = await read();
    catalog.resolve(Response.json({ models: [{ id: 'late' }] }, { status }));
    const stale = await first;
    expect(second.statusCode).toBe(200);
    expect(latest).toMatchObject({ status: 'disabled', username: 'later@example.test', accessToken: 'expired' });
    expect(stale.statusCode).toBe(409);
    expect(await read()).toEqual(latest);
    expect(await db.select().from(schema.modelAvailability).all()).toEqual([model]);
    expect(await db.select().from(schema.accountTokens).where(eq(schema.accountTokens.id, token.id)).get())
      .toMatchObject({ enabled: true, accountIdentityRevision: latest.identityRevision });
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it.each(['导入', '额度'])('%s已发起换新时，同凭据停用导入保留换新结果和停用选择', async (source) => {
    const { account, model } = await seedActiveCodexConnection();
    const importing = source === '导入';
    const started = createDeferred<void>();
    const exchange = createDeferred<Response>();
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 401 }))
      .mockImplementationOnce(() => { started.resolve(); return exchange.promise; })
      .mockResolvedValueOnce(codexUsage(41, 9));
    const first = (importing ? importExpiredCodex() : app.inject({
      method: 'POST', url: '/api/trpc/oauth.refreshQuota', payload: { accountIds: [account.id] },
    })).then((response) => response);
    await started.promise;
    const second = await app.inject({
      method: 'POST', url: '/api/trpc/oauth.import', payload: { data: {
        type: 'codex', account_id: 'subject', disabled: true, email: 'later@example.test',
        access_token: importing ? 'expired' : 'old', refresh_token: importing ? 'imported' : 'original-refresh',
      } },
    });
    exchange.resolve(Response.json({
      access_token: 'renewed', refresh_token: 'next', expires_in: 3600,
      id_token: buildJwt({ 'https://api.openai.com/auth': { chatgpt_account_id: 'subject' } }),
    }));
    const completed = await first;
    expect(second.statusCode).toBe(200);
    const saved = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    expect(saved).toMatchObject({
      username: 'later@example.test', status: 'disabled', accessToken: 'renewed',
      identityRevision: account.identityRevision + Number(importing),
    });
    expect(JSON.parse(saved.extraConfig).oauth.refreshToken).toBe('next');
    expect(completed.statusCode).toBe(importing ? 409 : 200);
    expect(fetchMock.mock.calls.map(([, init]) => init.method)).toEqual(importing ? ['GET', 'POST'] : ['GET', 'POST', 'GET']);
    expect(await db.select().from(schema.modelAvailability).all()).toEqual([model]);
  });

  it.each(['目录发现', '令牌换新'])('首次导入等待%s时再次启用导入，后者失败时恢复最初的活跃连接和目录', async (stage) => {
    const { account, model } = await seedActiveCodexConnection();
    const renewing = stage === '令牌换新';
    const started = createDeferred<void>();
    const pending = createDeferred<Response>();
    if (renewing) fetchMock.mockResolvedValueOnce(new Response(null, { status: 401 }));
    fetchMock.mockImplementationOnce(() => { started.resolve(); return pending.promise; })
      .mockResolvedValueOnce(new Response(null, { status: 503 }));
    const read = () => db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    const first = importExpiredCodex().then((response) => response);
    await started.promise;
    const second = app.inject({
      method: 'POST', url: '/api/trpc/oauth.import', payload: { data: {
        type: 'codex', account_id: 'subject', access_token: 'expired', refresh_token: 'imported', email: 'later@example.test',
      } },
    }).then((response) => response);
    await vi.waitFor(async () => expect(await read()).toMatchObject({ username: 'later@example.test', status: 'disabled' }));
    pending.resolve(Response.json(renewing ? {
      access_token: 'renewed', refresh_token: 'next', expires_in: 3600,
      id_token: buildJwt({ 'https://api.openai.com/auth': { chatgpt_account_id: 'subject' } }),
    } : { models: [{ id: 'late' }] }));
    expect((await first).statusCode).toBe(409);
    expect((await second).statusCode).toBe(500);
    const saved = await read();
    if (renewing) {
      expect(saved).toMatchObject({ username: 'original', status: 'active', accessToken: 'renewed' });
      expect(JSON.parse(saved.extraConfig)).toMatchObject({
        proxyUrl: 'http://127.0.0.1:8080', oauth: { refreshToken: 'next', lastDiscoveredModels: ['old'] },
      });
    } else {
      expect(saved).toEqual({ ...account, identityRevision: expect.any(Number) });
    }
    expect(await db.select().from(schema.modelAvailability).all()).toEqual([model]);
  });

  it('导入换新已提交但账号重读失败时，保留新凭据并恢复原连接', async () => {
    const { account, model } = await seedActiveCodexConnection();
    const singleflight = await import('../../services/oauth/refreshSingleflight.js');
    const refresh = singleflight.refreshOauthAccessTokenSingleflight;
    const prepare = vi.spyOn(Database.prototype, 'prepare');
    const renew = vi.spyOn(singleflight, 'refreshOauthAccessTokenSingleflight').mockImplementationOnce(async (...args) => {
      const result = await refresh(...args);
      prepare.mockImplementationOnce(() => { throw new Error('private-read-error'); });
      return result;
    });
    const idToken = buildJwt({ 'https://api.openai.com/auth': { chatgpt_account_id: 'subject' } });
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 401 }))
      .mockResolvedValueOnce(Response.json({ access_token: 'renewed', refresh_token: 'next', expires_in: 3600, id_token: idToken }));
    try {
      const response = await importExpiredCodex();
      expect(response.statusCode).toBe(500);
      expect(renew).toHaveBeenCalledWith(account.id, expect.any(Number), expect.objectContaining({ preserveStatus: true }));
      expect(response.json().error.message).toContain('已保存换新后的凭据');
      expect(response.body).not.toMatch(/private-|Failed query|身份已变更/);
      expect(fetchMock).toHaveBeenCalledTimes(2);
      const saved = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
      expect(saved).toMatchObject({ username: 'original', status: 'active', accessToken: 'renewed', oauthAccountKey: 'subject' });
      expect(JSON.parse(saved.extraConfig)).toMatchObject({
        proxyUrl: 'http://127.0.0.1:8080', oauth: { refreshToken: 'next', idToken, lastDiscoveredModels: ['old'] },
      });
      expect(await db.select().from(schema.modelAvailability).all()).toEqual([model]);
    } finally {
      renew.mockRestore();
      prepare.mockRestore();
    }
  });

  it.each([
    ['accountKey', 200], ['accountId', 503],
  ] as const)('导入换新返回另一账号的 %s 时保留原连接，即使目录会返回 %s', async (field, status) => {
    const { account, model } = await seedActiveCodexConnection();
    const { codexOauthProvider } = await import('../../services/oauth/codexProvider.js');
    const renew = vi.spyOn(codexOauthProvider, 'refreshAccessToken').mockResolvedValueOnce({
      accessToken: 'foreign-access', refreshToken: 'foreign-refresh', idToken: 'foreign-id', [field]: 'other',
    });
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 401 }))
      .mockResolvedValueOnce(Response.json({ models: [{ id: 'foreign-model' }] }, { status }));
    try {
      const response = await importExpiredCodex();
      expect(response.json().error.message).toBe('刷新令牌对应的 Codex 账号与目标连接不一致，原连接保持不变');
      expect(response.statusCode).toBe(400);
      expect(renew).toHaveBeenCalledTimes(1);
      expect(fetchMock).toHaveBeenCalledTimes(1);
      const [saved] = await db.select().from(schema.accounts).all();
      expect(saved).toEqual({ ...account, identityRevision: expect.any(Number) });
      expect(await db.select().from(schema.modelAvailability).all()).toEqual([model]);
    } finally {
      renew.mockRestore();
    }
  });

  it('导入时读取 Codex 模型超时说明本次连接未保存', async () => {
    const started = createDeferred<void>();
    fetchMock.mockImplementationOnce(() => { started.resolve(); return new Promise(() => {}); });
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    try {
      const pending = app.inject({
        method: 'POST', url: '/api/trpc/oauth.import', payload: { data: {
          type: 'codex', account_id: 'subject', access_token: 'fixture',
        } },
      }).then((response) => response);
      await started.promise;
      await vi.advanceTimersByTimeAsync(12_000);
      expect((await pending).json().error.message).toBe('已读取 Codex 令牌，但读取模型超时（12 秒）。本次连接未保存，请检查此连接使用的代理后重新导入');
      expect(await db.select().from(schema.accounts).all()).toEqual([]);
    } finally {
      vi.useRealTimers();
    }
  });

  it('imports a native codex oauth json object', async () => {
    fetchMock.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({
        models: [
          { id: 'gpt-5.4' },
        ],
      }),
      text: async () => JSON.stringify({ ok: true }),
    });

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/oauth.import',
      payload: {
        data: {
          type: 'codex',
          access_token: 'imported-access-token',
          refresh_token: 'imported-refresh-token',
          expired: '2026-04-12T11:26:13+08:00',
          last_refresh: '2026-04-02T11:26:14+08:00',
          id_token: buildJwt({
            email: 'imported-codex@example.com',
            'https://api.openai.com/auth': {
              chatgpt_account_id: 'chatgpt-imported-123',
              chatgpt_plan_type: 'plus',
            },
          }),
        },
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json().result.data).toMatchObject({
      success: true,
      imported: 1,
      skipped: 0,
      failed: 0,
    });

    const accounts = await db.select().from(schema.accounts).all();
    expect(accounts).toHaveLength(1);
    expect(accounts[0]).toMatchObject({
      username: 'imported-codex@example.com',
      accessToken: 'imported-access-token',
      oauthProvider: 'codex',
      oauthAccountKey: 'chatgpt-imported-123',
      status: 'active',
    });

    const parsedExtra = JSON.parse(accounts[0]?.extraConfig || '{}') as {
      credentialMode?: string;
      oauth?: {
        provider?: string;
        refreshToken?: string;
        email?: string;
        planType?: string;
        tokenExpiresAt?: number;
      };
    };
    expect(parsedExtra.credentialMode).toBe('session');
    expect(parsedExtra.oauth).toMatchObject({
      refreshToken: 'imported-refresh-token',
      email: 'imported-codex@example.com',
      planType: 'plus',
    });
    expect(parsedExtra.oauth?.tokenExpiresAt).toBe(Date.parse('2026-04-12T11:26:13+08:00'));
    expect(fetchMock).toHaveBeenCalledWith(
      `https://chatgpt.com/backend-api/codex/models?client_version=${CODEX_CLIENT_VERSION}`,
      expect.objectContaining({
        method: 'GET',
        headers: expect.objectContaining({
          Authorization: 'Bearer imported-access-token',
          Originator: 'codex_cli_rs',
        }),
      }),
    );
    const modelRows = await db.select().from(schema.modelAvailability).all();
    expect(modelRows).toEqual(expect.arrayContaining([
      expect.objectContaining({
        accountId: accounts[0]?.id,
        modelName: 'gpt-5.4',
        available: true,
      }),
    ]));
    const routeRows = await db.select().from(schema.routeChannels).all();
    expect(routeRows).toHaveLength(1);
    expect(routeRows[0]).toMatchObject({
      accountId: accounts[0]?.id,
    });
  });

  it('imports multiple native oauth json objects with shared proxy settings in one request', async () => {
    config.systemProxyUrl = 'http://127.0.0.1:7890';
    fetchMock
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          models: [{ id: 'gpt-5.4' }],
        }),
        text: async () => JSON.stringify({ ok: true }),
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          models: [{ id: 'gpt-5.4-mini' }],
        }),
        text: async () => JSON.stringify({ ok: true }),
      });

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/oauth.import',
      payload: {
        items: [
          {
            type: 'codex',
            access_token: 'imported-access-token-a',
            refresh_token: 'imported-refresh-token-a',
            email: 'imported-batch-a@example.com',
            account_id: 'chatgpt-imported-a',
          },
          {
            type: 'codex',
            access_token: 'imported-access-token-b',
            refresh_token: 'imported-refresh-token-b',
            email: 'imported-batch-b@example.com',
            account_id: 'chatgpt-imported-b',
          },
        ],
        useSystemProxy: true,
        proxyUrl: null,
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json().result.data).toMatchObject({
      success: true,
      imported: 2,
      failed: 0,
      skipped: 0,
    });

    const accounts = await db.select().from(schema.accounts).all();
    expect(accounts).toHaveLength(2);
    expect(accounts.map((row) => JSON.parse(row.extraConfig || '{}'))).toEqual(expect.arrayContaining([
      expect.objectContaining({
        useSystemProxy: true,
        proxyUrl: null,
      }),
      expect.objectContaining({
        useSystemProxy: true,
        proxyUrl: null,
      }),
    ]));

    const modelRows = await db.select().from(schema.modelAvailability).all();
    expect(modelRows).toHaveLength(2);
    const routeRows = await db.select().from(schema.routeChannels).all();
    expect(routeRows).toHaveLength(2);
  });

  async function changeSiteBeforeOauthWrite() {
    const registry = await import('../../services/oauth/oauthSiteRegistry.js');
    const ensure = registry.ensureOauthProviderSite;
    return vi.spyOn(registry, 'ensureOauthProviderSite').mockImplementationOnce(async (definition) => {
      const site = await ensure(definition);
      await db.update(schema.sites).set({ platform: 'openrouter' }).where(eq(schema.sites.id, site.id)).run();
      return site;
    });
  }

  it.each(['手动', '网页'])('OAuth %s回调期间站点变更时返回 409，会话保留原提示', async (kind) => {
    const { getOAuthProviderDefinition } = await import('../../services/oauth/providers.js');
    const provider = getOAuthProviderDefinition('codex')!;
    const start = await app.inject({
      method: 'POST', url: '/api/oauth/providers/codex/sessions', payload: { initialStatus: 'disabled' },
    });
    const { sessionId, authorizationUrl } = start.json();
    const state = new URL(authorizationUrl).searchParams.get('state')!;
    const query = new URLSearchParams({ state, code: 'example-code' });
    const prepare = await changeSiteBeforeOauthWrite();
    const exchange = vi.spyOn(provider, 'exchangeAuthorizationCode').mockResolvedValueOnce({
      accessToken: 'example-session', accountId: 'example-id',
    });
    try {
      const response = kind === '手动'
        ? await app.inject({
          method: 'POST', url: `/api/oauth/sessions/${sessionId}/callbacks`,
          payload: { callbackUrl: provider.loopback.redirectUri + '?' + query },
        })
        : await app.inject({ method: 'GET', url: '/api/oauth/callback/codex?' + query });
      expect(prepare).toHaveBeenCalledTimes(1);
      expect(response.statusCode).toBe(409);
      const message = '验证期间站点已变更，请重新打开表单';
      if (kind === '手动') expect(response.json().code).toBe('OAUTH_CONFLICT');
      else {
        expect(response.body).toContain('OAuth 授权失败');
        expect(response.body).not.toContain(message);
      }
      const session = await app.inject({ method: 'GET', url: '/api/oauth/sessions/' + sessionId });
      expect(session.json().code).toBe('identity_conflict');
      expect(await db.select().from(schema.accounts).all()).toHaveLength(0);
    } finally {
      prepare.mockRestore();
      exchange.mockRestore();
    }
  });

  it('OAuth 导入期间目标站点变更时不写入连接', async () => {
    const prepare = await changeSiteBeforeOauthWrite();
    try {
      const response = await app.inject({
        method: 'POST', url: '/api/trpc/oauth.import',
        payload: { items: [{ type: 'codex', access_token: 'example-session', account_id: 'example-id', disabled: true }] },
      });
      expect(prepare).toHaveBeenCalledTimes(1);
      expect(response.json().result.data).toMatchObject({
        imported: 0, failed: 1, items: [{ status: 'failed', message: '验证期间站点已变更，请重新打开表单' }],
      });
      expect(await db.select().from(schema.accounts).all()).toHaveLength(0);
    } finally {
      prepare.mockRestore();
    }
  });

  it('prefers explicit identity fields from native oauth json and preserves disabled status', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/oauth.import',
      payload: {
        data: {
          type: 'codex',
          access_token: 'imported-access-token',
          refresh_token: 'imported-refresh-token',
          account_id: 'explicit-account-id',
          email: 'explicit-user@example.com',
          disabled: true,
          id_token: buildJwt({
            email: 'claim-user@example.com',
            'https://api.openai.com/auth': {
              chatgpt_account_id: 'claim-account-id',
              chatgpt_plan_type: 'plus',
            },
          }),
        },
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json().result.data).toMatchObject({
      success: true,
      imported: 1,
      skipped: 0,
      failed: 0,
    });

    const accounts = await db.select().from(schema.accounts).all();
    expect(accounts).toHaveLength(1);
    expect(accounts[0]).toMatchObject({
      username: 'explicit-user@example.com',
      accessToken: 'imported-access-token',
      oauthProvider: 'codex',
      oauthAccountKey: 'explicit-account-id',
      status: 'disabled',
    });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('rejects a native oauth json object without access_token', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/oauth.import',
      payload: {
        data: {
          type: 'codex',
          refresh_token: 'imported-refresh-token',
        },
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().error).toMatchObject({
      message: 'OAuth 凭据缺少 access_token',
    });
  });

  it('rejects a native oauth json object with malformed expired', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/oauth.import',
      payload: {
        data: {
          type: 'codex',
          access_token: 'imported-access-token',
          expired: 'not-a-date',
        },
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().error).toMatchObject({
      message: 'OAuth 过期时间格式无效',
    });
  });

  it('rejects legacy sub2api oauth envelopes', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/oauth.import',
      payload: {
        data: {
          type: 'sub2api-data',
          version: 1,
          accounts: [],
          proxies: [],
        },
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().error).toMatchObject({
      message: '请提供原生 OAuth JSON，不再支持 Sub2API 导出格式',
    });
  });

  it('rejects oauth import arrays', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/oauth.import',
      payload: {
        data: [
          {
            type: 'codex',
            access_token: 'imported-access-token',
          },
        ],
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().error).toMatchObject({
      data: { code: 'BAD_REQUEST' },
    });
  });

  it('returns 500 and rolls back a newly imported oauth account when initial model discovery fails', async () => {
    fetchMock.mockResolvedValueOnce({
      ok: false,
      status: 503,
      json: async () => ({ error: 'unavailable' }),
      text: async () => 'unavailable',
    });

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/oauth.import',
      payload: {
        data: {
          type: 'codex',
          access_token: 'broken-imported-access-token',
          refresh_token: 'broken-imported-refresh-token',
          id_token: buildJwt({
            email: 'broken-import@example.com',
            'https://api.openai.com/auth': {
              chatgpt_account_id: 'broken-import-account',
              chatgpt_plan_type: 'plus',
            },
          }),
        },
      },
    });

    expect(response.statusCode).toBe(500);
    expect(response.json().error).toMatchObject({
      message: 'Codex 模型目录返回异常（HTTP 503），请稍后重试',
    });
    expect(await db.select().from(schema.accounts).all()).toHaveLength(0);
    expect(await db.select().from(schema.modelAvailability).all()).toHaveLength(0);
  });

  it('continues batch oauth import after one item fails and returns a full summary', async () => {
    fetchMock
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          models: [{ id: 'gpt-5.4' }],
        }),
        text: async () => JSON.stringify({ ok: true }),
      })
      .mockResolvedValueOnce({
        ok: false,
        status: 503,
        json: async () => ({ error: 'unavailable' }),
        text: async () => 'unavailable',
      });

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/oauth.import',
      payload: {
        items: [
          {
            type: 'codex',
            access_token: 'batch-success-access-token',
            refresh_token: 'batch-success-refresh-token',
            id_token: buildJwt({
              email: 'batch-success@example.com',
              'https://api.openai.com/auth': {
                chatgpt_account_id: 'batch-success-account',
                chatgpt_plan_type: 'plus',
              },
            }),
          },
          {
            type: 'codex',
            access_token: 'batch-failed-access-token',
            refresh_token: 'batch-failed-refresh-token',
            id_token: buildJwt({
              email: 'batch-failed@example.com',
              'https://api.openai.com/auth': {
                chatgpt_account_id: 'batch-failed-account',
                chatgpt_plan_type: 'plus',
              },
            }),
          },
        ],
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json().result.data).toMatchObject({
      success: false,
      imported: 1,
      failed: 1,
      items: [
        expect.objectContaining({
          name: '#1',
          status: 'imported',
        }),
        expect.objectContaining({
          name: '#2',
          status: 'failed',
          message: 'Codex 模型目录返回异常（HTTP 503），请稍后重试',
        }),
      ],
    });

    const accounts = await db.select().from(schema.accounts).all();
    expect(accounts).toHaveLength(1);
    expect(accounts[0]?.username).toBe('batch-success@example.com');
    expect(await db.select().from(schema.modelAvailability).all()).toHaveLength(1);
  });

  it('rate limits repeated oauth import requests', async () => {
    for (let attempt = 1; attempt < 20; attempt++) {
      const rejected = await app.inject({ method: 'POST', url: '/api/trpc/oauth.import', payload: { data: { type: 'unsupported' } } });
      expect(rejected.statusCode).toBe(400);
    }


    fetchMock.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({
        models: [{ id: 'gpt-5.4' }],
      }),
      text: async () => JSON.stringify({ ok: true }),
    });

    const payload = {
      data: {
        type: 'codex',
        access_token: 'limited-access-token',
        refresh_token: 'limited-refresh-token',
        id_token: buildJwt({
          email: 'limited@example.com',
          'https://api.openai.com/auth': {
            chatgpt_account_id: 'limited-account',
            chatgpt_plan_type: 'plus',
          },
        }),
      },
    };

    const first = await app.inject({
      method: 'POST',
      url: '/api/trpc/oauth.import',
      payload,
    });
    const second = await app.inject({
      method: 'POST',
      url: '/api/trpc/oauth.import',
      payload,
    });

    expect(first.statusCode).toBe(200);
    expect(second.statusCode).toBe(429);
    expect(second.json().error).toMatchObject({
      message: '请求过于频繁，请稍后再试',
    });
  });

  it('creates and deletes an oauth route unit, collapsing grouped accounts into one route channel', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'ChatGPT Codex OAuth',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
      status: 'active',
    }).returning().get();

    const accountA = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'pool-a@example.com',
      accessToken: 'oauth-access-token-a',
      apiToken: null,
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'chatgpt-pool-a',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'codex',
          accountId: 'chatgpt-pool-a',
          accountKey: 'chatgpt-pool-a',
          email: 'pool-a@example.com',
        },
      }),
    }).returning().get();
    const accountB = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'pool-b@example.com',
      accessToken: 'oauth-access-token-b',
      apiToken: null,
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'chatgpt-pool-b',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'codex',
          accountId: 'chatgpt-pool-b',
          accountKey: 'chatgpt-pool-b',
          email: 'pool-b@example.com',
        },
      }),
    }).returning().get();

    await db.insert(schema.modelAvailability).values([
      {
        accountId: accountA.id,
        modelName: 'gpt-5.4',
        available: true,
      },
      {
        accountId: accountB.id,
        modelName: 'gpt-5.4',
        available: true,
      },
    ]).run();

    const { rebuildRoutesOnly } = await import('../../services/routeRefreshWorkflow.js');
    await rebuildRoutesOnly();
    expect(await db.select().from(schema.routeChannels).all()).toHaveLength(2);

    const createResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/oauth.createUnit',
      payload: {
        accountIds: [accountA.id, accountB.id],
        name: 'Codex Pool',
        strategy: 'round_robin',
      },
    });

    expect(createResponse.statusCode).toBe(200);
    expect(createResponse.json().result.data).toMatchObject({
      success: true,
      routeUnit: expect.objectContaining({
        name: 'Codex Pool',
        strategy: 'round_robin',
        memberCount: 2,
      }),
    });

    const groupedChannels = await db.select().from(schema.routeChannels).all();
    expect(groupedChannels).toHaveLength(1);
    expect(groupedChannels[0]).toMatchObject({
      oauthRouteUnitId: expect.any(Number),
    });

    const listResponse = await app.inject({
      method: 'GET',
      url: '/api/oauth/connections',
    });
    expect(listResponse.statusCode).toBe(200);
    expect(listResponse.json()).toMatchObject({
      items: expect.arrayContaining([
        expect.objectContaining({
          accountId: accountA.id,
          routeUnit: expect.objectContaining({
            name: 'Codex Pool',
            strategy: 'round_robin',
            memberCount: 2,
          }),
        }),
        expect.objectContaining({
          accountId: accountB.id,
          routeUnit: expect.objectContaining({
            name: 'Codex Pool',
            strategy: 'round_robin',
            memberCount: 2,
          }),
        }),
      ]),
    });

    const deleteResponse = await app.inject({
      method: 'POST',
      payload: { routeUnitId: groupedChannels[0]?.oauthRouteUnitId }, url: '/api/trpc/oauth.deleteUnit',
    });
    expect(deleteResponse.statusCode).toBe(200);
    expect(deleteResponse.json().result.data).toMatchObject({ success: true });

    const splitChannels = await db.select().from(schema.routeChannels).all();
    expect(splitChannels).toHaveLength(2);
    expect(splitChannels.every((row) => row.oauthRouteUnitId == null)).toBe(true);
  });

  it('rolls back oauth route unit creation when route rebuild fails', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'ChatGPT Codex OAuth',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
      status: 'active',
    }).returning().get();

    const first = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'rollback-create-a@example.com',
      accessToken: 'rollback-create-access-a',
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'rollback-create-a',
      extraConfig: JSON.stringify({
        oauth: {
          provider: 'codex',
          accountId: 'rollback-create-a',
          accountKey: 'rollback-create-a',
          email: 'rollback-create-a@example.com',
          refreshToken: 'rollback-create-refresh-a',
        },
      }),
    }).returning().get();
    const second = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'rollback-create-b@example.com',
      accessToken: 'rollback-create-access-b',
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'rollback-create-b',
      extraConfig: JSON.stringify({
        oauth: {
          provider: 'codex',
          accountId: 'rollback-create-b',
          accountKey: 'rollback-create-b',
          email: 'rollback-create-b@example.com',
          refreshToken: 'rollback-create-refresh-b',
        },
      }),
    }).returning().get();

    await db.insert(schema.modelAvailability).values([
      { accountId: first.id, modelName: 'gpt-5.4', available: true },
      { accountId: second.id, modelName: 'gpt-5.4', available: true },
    ]).run();

    const routeRefreshWorkflow = await import('../../services/routeRefreshWorkflow.js');
    await routeRefreshWorkflow.rebuildRoutesOnly();
    const rebuildSpy = vi.spyOn(routeRefreshWorkflow, 'rebuildRoutesOnly');
    rebuildSpy.mockImplementationOnce(async () => {
      throw new Error('route rebuild failed');
    });

    try {
      const response = await app.inject({
        method: 'POST',
        url: '/api/trpc/oauth.createUnit',
        payload: {
          accountIds: [first.id, second.id],
          name: 'Rollback Pool',
          strategy: 'round_robin',
        },
      });

      expect(response.statusCode).toBe(500);
      expect(response.json().error).toMatchObject({
        data: { code: 'INTERNAL_SERVER_ERROR' },
      });
      expect(await db.select().from(schema.oauthRouteUnits).all()).toHaveLength(0);
      expect(await db.select().from(schema.oauthRouteUnitMembers).all()).toHaveLength(0);
      const routeChannels = await db.select().from(schema.routeChannels).all();
      expect(routeChannels).toHaveLength(2);
      expect(routeChannels.every((row) => row.oauthRouteUnitId == null)).toBe(true);
    } finally {
      rebuildSpy.mockRestore();
    }
  });

  it('rolls back oauth route unit deletion when route rebuild fails', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'ChatGPT Codex OAuth',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
      status: 'active',
    }).returning().get();

    const first = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'rollback-delete-a@example.com',
      accessToken: 'rollback-delete-access-a',
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'rollback-delete-a',
      extraConfig: JSON.stringify({
        oauth: {
          provider: 'codex',
          accountId: 'rollback-delete-a',
          accountKey: 'rollback-delete-a',
          email: 'rollback-delete-a@example.com',
          refreshToken: 'rollback-delete-refresh-a',
        },
      }),
    }).returning().get();
    const second = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'rollback-delete-b@example.com',
      accessToken: 'rollback-delete-access-b',
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'rollback-delete-b',
      extraConfig: JSON.stringify({
        oauth: {
          provider: 'codex',
          accountId: 'rollback-delete-b',
          accountKey: 'rollback-delete-b',
          email: 'rollback-delete-b@example.com',
          refreshToken: 'rollback-delete-refresh-b',
        },
      }),
    }).returning().get();

    await db.insert(schema.modelAvailability).values([
      { accountId: first.id, modelName: 'gpt-5.4', available: true },
      { accountId: second.id, modelName: 'gpt-5.4', available: true },
    ]).run();

    const routeRefreshWorkflow = await import('../../services/routeRefreshWorkflow.js');
    await routeRefreshWorkflow.rebuildRoutesOnly();

    const createResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/oauth.createUnit',
      payload: {
        accountIds: [first.id, second.id],
        name: 'Rollback Delete Pool',
        strategy: 'round_robin',
      },
    });
    expect(createResponse.statusCode).toBe(200);
    const routeUnitId = createResponse.json().result.data.routeUnit?.id as number;

    const rebuildSpy = vi.spyOn(routeRefreshWorkflow, 'rebuildRoutesOnly');
    rebuildSpy.mockImplementationOnce(async () => {
      throw new Error('route rebuild failed');
    });

    try {
      const response = await app.inject({
        method: 'POST',
        payload: { routeUnitId: routeUnitId }, url: '/api/trpc/oauth.deleteUnit',
      });

      expect(response.statusCode).toBe(500);
      expect(response.json().error).toMatchObject({
        data: { code: 'INTERNAL_SERVER_ERROR' },
      });

      const routeUnits = await db.select().from(schema.oauthRouteUnits).all();
      expect(routeUnits).toHaveLength(1);
      const members = await db.select().from(schema.oauthRouteUnitMembers).all();
      expect(members).toHaveLength(2);
      const routeChannels = await db.select().from(schema.routeChannels).all();
      expect(routeChannels).toHaveLength(1);
      expect(routeChannels[0]?.oauthRouteUnitId).toBe(routeUnitId);
    } finally {
      rebuildSpy.mockRestore();
    }
  });

  it('restores oauth route unit route channels when delete rebuild keeps failing', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'ChatGPT Codex OAuth',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
      status: 'active',
    }).returning().get();

    const first = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'rollback-delete-double-fail-a@example.com',
      accessToken: 'rollback-delete-double-fail-access-a',
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'rollback-delete-double-fail-a',
      extraConfig: JSON.stringify({
        oauth: {
          provider: 'codex',
          accountId: 'rollback-delete-double-fail-a',
          accountKey: 'rollback-delete-double-fail-a',
          email: 'rollback-delete-double-fail-a@example.com',
          refreshToken: 'rollback-delete-double-fail-refresh-a',
        },
      }),
    }).returning().get();
    const second = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'rollback-delete-double-fail-b@example.com',
      accessToken: 'rollback-delete-double-fail-access-b',
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'rollback-delete-double-fail-b',
      extraConfig: JSON.stringify({
        oauth: {
          provider: 'codex',
          accountId: 'rollback-delete-double-fail-b',
          accountKey: 'rollback-delete-double-fail-b',
          email: 'rollback-delete-double-fail-b@example.com',
          refreshToken: 'rollback-delete-double-fail-refresh-b',
        },
      }),
    }).returning().get();

    await db.insert(schema.modelAvailability).values([
      { accountId: first.id, modelName: 'gpt-5.4', available: true },
      { accountId: second.id, modelName: 'gpt-5.4', available: true },
    ]).run();

    const routeRefreshWorkflow = await import('../../services/routeRefreshWorkflow.js');
    await routeRefreshWorkflow.rebuildRoutesOnly();

    const createResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/oauth.createUnit',
      payload: {
        accountIds: [first.id, second.id],
        name: 'Rollback Delete Double Fail Pool',
        strategy: 'round_robin',
      },
    });
    expect(createResponse.statusCode).toBe(200);
    const routeUnitId = createResponse.json().result.data.routeUnit?.id as number;

    const rebuildSpy = vi.spyOn(routeRefreshWorkflow, 'rebuildRoutesOnly');
    rebuildSpy.mockImplementation(async () => {
      throw new Error('route rebuild failed');
    });

    try {
      const response = await app.inject({
        method: 'POST',
        payload: { routeUnitId: routeUnitId }, url: '/api/trpc/oauth.deleteUnit',
      });

      expect(response.statusCode).toBe(500);
      expect(response.json().error).toMatchObject({
        data: { code: 'INTERNAL_SERVER_ERROR' },
      });

      const routeUnits = await db.select().from(schema.oauthRouteUnits).all();
      expect(routeUnits).toHaveLength(1);
      const members = await db.select().from(schema.oauthRouteUnitMembers).all();
      expect(members).toHaveLength(2);
      const routeChannels = await db.select().from(schema.routeChannels).all();
      expect(routeChannels).toHaveLength(1);
      expect(routeChannels[0]?.oauthRouteUnitId).toBe(routeUnitId);
    } finally {
      rebuildSpy.mockRestore();
    }
  });

  it('rejects unnormalized route unit strategy values from the HTTP payload', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'ChatGPT Codex OAuth',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
      status: 'active',
    }).returning().get();

    const first = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'normalized-strategy-a@example.com',
      accessToken: 'normalized-strategy-access-a',
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'normalized-strategy-a',
      extraConfig: JSON.stringify({
        oauth: {
          provider: 'codex',
          accountId: 'normalized-strategy-a',
          accountKey: 'normalized-strategy-a',
          email: 'normalized-strategy-a@example.com',
          refreshToken: 'normalized-strategy-refresh-a',
        },
      }),
    }).returning().get();
    const second = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'normalized-strategy-b@example.com',
      accessToken: 'normalized-strategy-access-b',
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'normalized-strategy-b',
      extraConfig: JSON.stringify({
        oauth: {
          provider: 'codex',
          accountId: 'normalized-strategy-b',
          accountKey: 'normalized-strategy-b',
          email: 'normalized-strategy-b@example.com',
          refreshToken: 'normalized-strategy-refresh-b',
        },
      }),
    }).returning().get();

    await db.insert(schema.modelAvailability).values([
      { accountId: first.id, modelName: 'gpt-5.4', available: true },
      { accountId: second.id, modelName: 'gpt-5.4', available: true },
    ]).run();

    const routeRefreshWorkflow = await import('../../services/routeRefreshWorkflow.js');
    await routeRefreshWorkflow.rebuildRoutesOnly();

    const createResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/oauth.createUnit',
      payload: {
        accountIds: [first.id, second.id],
        name: 'Normalized Strategy Pool',
        strategy: '  STICK_UNTIL_UNAVAILABLE  ',
      },
    });

    expect(createResponse.statusCode).toBe(400);
    expect(createResponse.json().error.data.code).toBe('BAD_REQUEST');





  });

  it('imports multiple oauth json objects in one batch and applies the explicit system proxy setting', async () => {
    config.systemProxyUrl = 'http://127.0.0.1:7890';
    fetchMock.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({
        models: [{ id: 'gpt-5.4' }],
      }),
      text: async () => JSON.stringify({ ok: true }),
    });

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/oauth.import',
      payload: {
        items: [
          {
            type: 'codex',
            access_token: 'batch-active-access-token',
            refresh_token: 'batch-active-refresh-token',
            email: 'batch-active@example.com',
            account_id: 'batch-active-account',
          },
          {
            type: 'codex',
            access_token: 'batch-disabled-access-token',
            refresh_token: 'batch-disabled-refresh-token',
            email: 'batch-disabled@example.com',
            account_id: 'batch-disabled-account',
            disabled: true,
          },
        ],
        useSystemProxy: true,
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json().result.data).toMatchObject({
      success: true,
      imported: 2,
      failed: 0,
    });

    const accounts = await db.select().from(schema.accounts).all();
    expect(accounts).toHaveLength(2);
    expect(accounts.map((account) => JSON.parse(account.extraConfig || '{}'))).toEqual(expect.arrayContaining([
      expect.objectContaining({
        useSystemProxy: true,
      }),
    ]));

    const routeRows = await db.select().from(schema.routeChannels).all();
    expect(routeRows).toHaveLength(1);
  });

  it('creates and deletes an oauth route unit, collapsing and restoring route channels', async () => {
    const buildOauthExtraConfig = (email: string, accountKey: string) => JSON.stringify({
      credentialMode: 'session',
      oauth: {
        provider: 'codex',
        accountId: accountKey,
        accountKey,
        email,
        planType: 'plus',
        refreshToken: `refresh-${accountKey}`,
      },
    });

    const site = await db.insert(schema.sites).values({
      name: 'ChatGPT Codex OAuth',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
      status: 'active',
    }).returning().get();

    const first = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'pool-a@example.com',
      accessToken: 'access-a',
      apiToken: null,
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'pool-a',
      extraConfig: buildOauthExtraConfig('pool-a@example.com', 'pool-a'),
    }).returning().get();
    const second = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'pool-b@example.com',
      accessToken: 'access-b',
      apiToken: null,
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'pool-b',
      extraConfig: buildOauthExtraConfig('pool-b@example.com', 'pool-b'),
    }).returning().get();

    await db.insert(schema.modelAvailability).values([
      {
        accountId: first.id,
        modelName: 'gpt-5.4',
        available: true,
      },
      {
        accountId: second.id,
        modelName: 'gpt-5.4',
        available: true,
      },
    ]).run();

    const routeRefreshWorkflow = await import('../../services/routeRefreshWorkflow.js');
    await routeRefreshWorkflow.rebuildRoutesOnly();

    expect(await db.select().from(schema.routeChannels).all()).toHaveLength(2);

    const createResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/oauth.createUnit',
      payload: {
        accountIds: [first.id, second.id],
        name: 'Codex Pool',
        strategy: 'round_robin',
      },
    });

    expect(createResponse.statusCode).toBe(200);
    const createBody = createResponse.json().result.data as { success?: boolean; routeUnit?: { id?: number } };
    expect(createBody).toMatchObject({
      success: true,
      routeUnit: {
        name: 'Codex Pool',
        strategy: 'round_robin',
      },
    });

    const routeRows = await db.select().from(schema.routeChannels).all();
    expect(routeRows).toHaveLength(1);

    const connectionsResponse = await app.inject({
      method: 'GET',
      url: '/api/oauth/connections',
    });
    expect(connectionsResponse.statusCode).toBe(200);
    expect(connectionsResponse.json()).toMatchObject({
      items: expect.arrayContaining([
        expect.objectContaining({
          accountId: first.id,
          routeUnit: expect.objectContaining({
            name: 'Codex Pool',
            strategy: 'round_robin',
            memberCount: 2,
          }),
        }),
        expect.objectContaining({
          accountId: second.id,
          routeUnit: expect.objectContaining({
            name: 'Codex Pool',
            strategy: 'round_robin',
            memberCount: 2,
          }),
        }),
      ]),
    });

    const deleteResponse = await app.inject({
      method: 'POST',
      payload: { routeUnitId: createBody.routeUnit?.id }, url: '/api/trpc/oauth.deleteUnit',
    });

    expect(deleteResponse.statusCode).toBe(200);
    expect(deleteResponse.json().result.data).toMatchObject({
      success: true,
    });
    expect(await db.select().from(schema.routeChannels).all()).toHaveLength(2);
  });

  it('updates oauth account proxy settings without starting a new oauth session and refreshes routes', async () => {
    fetchMock.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => ({
        models: [{ id: 'gpt-5.4' }],
      }),
      text: async () => JSON.stringify({ ok: true }),
    });

    const site = await db.insert(schema.sites).values({
      name: 'ChatGPT Codex OAuth',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
      status: 'active',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'codex-save-proxy@example.com',
      accessToken: 'oauth-access-token',
      apiToken: null,
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'codex-save-proxy-account',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'codex',
          accountId: 'codex-save-proxy-account',
          accountKey: 'codex-save-proxy-account',
          email: 'codex-save-proxy@example.com',
        },
      }),
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/oauth.updateProxy',
      payload: {
        accountId: account.id, expectedIdentityRevision: 1,
        useSystemProxy: true,
        proxyUrl: null,
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json().result.data).toMatchObject({
      modelRefresh: { status: 'success' },
      useSystemProxy: true,
      hasProxy: false,

    });

    const stored = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    expect(JSON.parse(stored?.extraConfig || '{}')).toMatchObject({
      useSystemProxy: true,
      proxyUrl: null,
    });

    const modelRows = await db.select().from(schema.modelAvailability).all();
    expect(modelRows).toEqual(expect.arrayContaining([
      expect.objectContaining({
        accountId: account.id,
        modelName: 'gpt-5.4',
        available: true,
      }),
    ]));

    const routeRows = await db.select().from(schema.tokenRoutes).all();
    expect(routeRows).toEqual(expect.arrayContaining([
      expect.objectContaining({
        modelPattern: 'gpt-5.4',
      }),
    ]));
    const routeChannels = await db.select().from(schema.routeChannels).all();
    expect(routeChannels).toHaveLength(1);
  });

  it('imports multiple native oauth json objects in one batch request and applies shared system proxy settings', async () => {
    fetchMock
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          models: [{ id: 'gpt-5.4' }],
        }),
        text: async () => JSON.stringify({ ok: true }),
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          models: [{ id: 'gpt-5.4-mini' }],
        }),
        text: async () => JSON.stringify({ ok: true }),
      });

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/oauth.import',
      payload: {
        items: [
          {
            type: 'codex',
            access_token: 'batch-import-access-a',
            refresh_token: 'batch-import-refresh-a',
            id_token: buildJwt({
              email: 'batch-a@example.com',
              'https://api.openai.com/auth': {
                chatgpt_account_id: 'batch-account-a',
                chatgpt_plan_type: 'plus',
              },
            }),
          },
          {
            type: 'codex',
            access_token: 'batch-import-access-b',
            refresh_token: 'batch-import-refresh-b',
            id_token: buildJwt({
              email: 'batch-b@example.com',
              'https://api.openai.com/auth': {
                chatgpt_account_id: 'batch-account-b',
                chatgpt_plan_type: 'team',
              },
            }),
          },
        ],
        useSystemProxy: true,
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json().result.data).toMatchObject({
      success: true,
      imported: 2,
      failed: 0,
    });

    const accounts = await db.select().from(schema.accounts).all();
    expect(accounts).toHaveLength(2);
    expect(accounts.map((row) => JSON.parse(row.extraConfig || '{}').useSystemProxy)).toEqual([true, true]);

    const modelRows = await db.select().from(schema.modelAvailability).all();
    expect(modelRows).toEqual(expect.arrayContaining([
      expect.objectContaining({ modelName: 'gpt-5.4', available: true }),
      expect.objectContaining({ modelName: 'gpt-5.4-mini', available: true }),
    ]));

    const routeRows = await db.select().from(schema.tokenRoutes).all();
    expect(routeRows.map((row) => row.modelPattern).sort()).toEqual(['gpt-5.4', 'gpt-5.4-mini']);
    const routeChannels = await db.select().from(schema.routeChannels).all();
    expect(routeChannels).toHaveLength(2);
  });

  it('creates an oauth route unit and collapses multiple oauth accounts into one route channel', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'ChatGPT Codex OAuth',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
      status: 'active',
    }).returning().get();

    const accountA = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'pool-a@example.com',
      accessToken: 'oauth-access-pool-a',
      apiToken: null,
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'pool-account-a',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'codex',
          accountId: 'pool-account-a',
          accountKey: 'pool-account-a',
          email: 'pool-a@example.com',
        },
      }),
    }).returning().get();
    const accountB = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'pool-b@example.com',
      accessToken: 'oauth-access-pool-b',
      apiToken: null,
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'pool-account-b',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'codex',
          accountId: 'pool-account-b',
          accountKey: 'pool-account-b',
          email: 'pool-b@example.com',
        },
      }),
    }).returning().get();

    await db.insert(schema.modelAvailability).values([
      {
        accountId: accountA.id,
        modelName: 'gpt-5.4',
        available: true,
      },
      {
        accountId: accountB.id,
        modelName: 'gpt-5.4',
        available: true,
      },
    ]).run();
    await rebuildRoutesOnly();

    expect(await db.select().from(schema.routeChannels).all()).toHaveLength(2);

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/oauth.createUnit',
      payload: {
        accountIds: [accountA.id, accountB.id],
        name: 'Codex Pool',
        strategy: 'round_robin',
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json().result.data).toMatchObject({
      success: true,
      routeUnit: {
        name: 'Codex Pool',
        strategy: 'round_robin',
        memberCount: 2,
      },
    });

    const routeChannels = await db.select().from(schema.routeChannels).all();
    expect(routeChannels).toHaveLength(1);

    const connectionsResponse = await app.inject({
      method: 'GET',
      url: '/api/oauth/connections',
    });
    expect(connectionsResponse.statusCode).toBe(200);
    expect(connectionsResponse.json()).toMatchObject({
      items: expect.arrayContaining([
        expect.objectContaining({
          accountId: accountA.id,
          routeUnit: expect.objectContaining({
            kind: 'route_unit',
            id: expect.any(Number),
            name: 'Codex Pool',
            strategy: 'round_robin',
            memberCount: 2,
          }),
        }),
        expect.objectContaining({
          accountId: accountB.id,
          routeUnit: expect.objectContaining({
            kind: 'route_unit',
            id: expect.any(Number),
            name: 'Codex Pool',
            strategy: 'round_robin',
            memberCount: 2,
          }),
        }),
      ]),
    });
  });

  it('deletes an oauth route unit and restores single-account route channels', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'ChatGPT Codex OAuth',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
      status: 'active',
    }).returning().get();

    const accountA = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'split-a@example.com',
      accessToken: 'oauth-access-split-a',
      apiToken: null,
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'split-account-a',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'codex',
          accountId: 'split-account-a',
          accountKey: 'split-account-a',
          email: 'split-a@example.com',
        },
      }),
    }).returning().get();
    const accountB = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'split-b@example.com',
      accessToken: 'oauth-access-split-b',
      apiToken: null,
      status: 'active',
      oauthProvider: 'codex',
      oauthAccountKey: 'split-account-b',
      extraConfig: JSON.stringify({
        credentialMode: 'session',
        oauth: {
          provider: 'codex',
          accountId: 'split-account-b',
          accountKey: 'split-account-b',
          email: 'split-b@example.com',
        },
      }),
    }).returning().get();

    await db.insert(schema.modelAvailability).values([
      {
        accountId: accountA.id,
        modelName: 'gpt-5.4',
        available: true,
      },
      {
        accountId: accountB.id,
        modelName: 'gpt-5.4',
        available: true,
      },
    ]).run();
    await rebuildRoutesOnly();

    const created = await app.inject({
      method: 'POST',
      url: '/api/trpc/oauth.createUnit',
      payload: {
        accountIds: [accountA.id, accountB.id],
        name: 'Codex Split Pool',
        strategy: 'stick_until_unavailable',
      },
    });
    const routeUnitId = (created.json().result.data as { routeUnit?: { id?: number } }).routeUnit?.id;
    expect(typeof routeUnitId).toBe('number');

    const deleteResponse = await app.inject({
      method: 'POST',
      payload: { routeUnitId: routeUnitId }, url: '/api/trpc/oauth.deleteUnit',
    });
    expect(deleteResponse.statusCode).toBe(200);
    expect(deleteResponse.json().result.data).toMatchObject({
      success: true,
    });

    const routeChannels = await db.select().from(schema.routeChannels).all();
    expect(routeChannels).toHaveLength(2);

    const connectionsResponse = await app.inject({
      method: 'GET',
      url: '/api/oauth/connections',
    });
    expect(connectionsResponse.statusCode).toBe(200);
    const items = (connectionsResponse.json() as { items: Array<{ routeUnit?: { kind?: string } | null }> }).items;
    expect(items.every((item) => item.routeUnit?.kind !== 'route_unit')).toBe(true);
  });

  it('keeps multiple codex team workspaces with the same email as separate oauth connections', async () => {
    const buildTokenExchange = (accountId: string) => ({
      ok: true,
      status: 200,
      json: async () => ({
        access_token: `oauth-access-token-${accountId}`,
        refresh_token: `oauth-refresh-token-${accountId}`,
        id_token: buildJwt({
          email: 'team-user@example.com',
          'https://api.openai.com/auth': {
            chatgpt_account_id: accountId,
            chatgpt_plan_type: 'team',
          },
        }),
        expires_in: 3600,
        token_type: 'Bearer',
      }),
      text: async () => JSON.stringify({ ok: true }),
    });

    const buildModelDiscovery = (modelId: string) => ({
      ok: true,
      status: 200,
      json: async () => ({
        models: [{ id: modelId }],
      }),
      text: async () => JSON.stringify({ ok: true }),
    });

    fetchMock
      .mockResolvedValueOnce(buildTokenExchange('chatgpt-team-account-a'))
      .mockResolvedValueOnce(buildModelDiscovery('gpt-5.4'))
      .mockResolvedValueOnce(buildTokenExchange('chatgpt-team-account-b'))
      .mockResolvedValueOnce(buildModelDiscovery('gpt-5.4'));

    const startFirstResponse = await app.inject({
      method: 'POST',
      payload: {}, url: '/api/oauth/providers/codex/sessions',
      headers: {
        host: 'metapi.example',
        'x-forwarded-proto': 'https',
      },
    });
    const firstSession = startFirstResponse.json() as { sessionId: string; authorizationUrl: string };

    const submitFirstCallback = await app.inject({
      method: 'POST',
      url: `/api/oauth/sessions/${firstSession.sessionId}/callbacks`,
      payload: {
        callbackUrl: `http://localhost:1455/auth/callback?state=${encodeURIComponent(new URL(firstSession.authorizationUrl).searchParams.get('state')!)}&code=oauth-code-team-a`,
      },
    });
    expect(submitFirstCallback.statusCode).toBe(200);

    const startSecondResponse = await app.inject({
      method: 'POST',
      payload: {}, url: '/api/oauth/providers/codex/sessions',
      headers: {
        host: 'metapi.example',
        'x-forwarded-proto': 'https',
      },
    });
    const secondSession = startSecondResponse.json() as { sessionId: string; authorizationUrl: string };

    const submitSecondCallback = await app.inject({
      method: 'POST',
      url: `/api/oauth/sessions/${secondSession.sessionId}/callbacks`,
      payload: {
        callbackUrl: `http://localhost:1455/auth/callback?state=${encodeURIComponent(new URL(secondSession.authorizationUrl).searchParams.get('state')!)}&code=oauth-code-team-b`,
      },
    });
    expect(submitSecondCallback.statusCode).toBe(200);

    const accounts = await db.select().from(schema.accounts)
      .where(eq(schema.accounts.oauthProvider, 'codex'))
      .orderBy(schema.accounts.id)
      .all();

    expect(accounts).toHaveLength(2);
    expect(accounts.map((account) => account.oauthAccountKey)).toEqual([
      'chatgpt-team-account-a',
      'chatgpt-team-account-b',
    ]);

    const connectionsResponse = await app.inject({
      method: 'GET',
      url: '/api/oauth/connections',
    });

    expect(connectionsResponse.statusCode).toBe(200);
    expect(connectionsResponse.json()).toMatchObject({
      total: 2,
      items: expect.arrayContaining([
        expect.objectContaining({
          provider: 'codex',
          accountKey: 'chatgpt-team-account-a',
        }),
        expect.objectContaining({
          provider: 'codex',
          accountKey: 'chatgpt-team-account-b',
        }),
      ]),
    });
  });

  it('backfills structured oauth identity columns for legacy oauth rows before listing connections', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'Legacy Codex',
      url: 'https://codex.example.com',
      platform: 'codex',
      status: 'active',
      useSystemProxy: false,
      isPinned: false,
      globalWeight: 1,
      sortOrder: 0,
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'legacy-user@example.com',
      accessToken: 'legacy-oauth-access-token',
      status: 'active',
      extraConfig: JSON.stringify({
        oauth: {
          provider: 'codex',
          accountKey: 'legacy-chatgpt-account',
          projectId: 'legacy-project',
          refreshToken: 'legacy-refresh-token',
          modelDiscoveryStatus: 'healthy',
        },
      }),
      isPinned: false,
      sortOrder: 0,
    }).returning().get();

    expect(account.oauthProvider).toBeNull();
    expect(account.oauthAccountKey).toBeNull();
    expect(account.oauthProjectId).toBeNull();

    const response = await app.inject({
      method: 'GET',
      url: '/api/oauth/connections',
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      total: 1,
      items: [
        expect.objectContaining({
          provider: 'codex',
          accountKey: 'legacy-chatgpt-account',
          projectId: 'legacy-project',
          username: 'legacy-user@example.com',
        }),
      ],
    });

    const backfilled = await db.select().from(schema.accounts)
      .where(eq(schema.accounts.id, account.id))
      .get();

    expect(backfilled).toEqual(expect.objectContaining({
      oauthProvider: 'codex',
      oauthAccountKey: 'legacy-chatgpt-account',
      oauthProjectId: 'legacy-project',
    }));
  });

  it('rejects malformed manual callback submissions', async () => {
    const startResponse = await app.inject({
      method: 'POST',
      payload: {}, url: '/api/oauth/providers/claude/sessions',
      headers: {
        host: 'metapi.example',
        'x-forwarded-proto': 'https',
      },
    });
    const startBody = startResponse.json() as { sessionId: string; authorizationUrl: string };

    const callbackResponse = await app.inject({
      method: 'POST',
      url: `/api/oauth/sessions/${startBody.sessionId}/callbacks`,
      payload: {
        callbackUrl: 'not-a-valid-url',
      },
    });

    expect(callbackResponse.statusCode).toBe(400);
    expect(callbackResponse.json()).toMatchObject({
      code: 'BAD_REQUEST',
    });
  });

  it('OAuth 列表分别返回站点、账号开关和综合状态，供管理员按需恢复', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'Host', url: 'https://api.anthropic.com', platform: 'claude', status: 'disabled',
    }).returning().get();
    await db.insert(schema.accounts).values({
      siteId: site.id, username: 'chosen', oauthProvider: 'claude', accessToken: 'sample', status: 'active',
    }).run();
    const url = `/api/oauth/connections?siteId=${site.id}`;
    const response = await app.inject({ method: 'GET', url });
    expect(response.json()).toMatchObject({
      items: [{ status: 'abnormal', accountStatus: 'active', site: { status: 'disabled' } }],
    });
    await db.update(schema.sites).set({ status: 'active' }).where(eq(schema.sites.id, site.id)).run();
    await db.update(schema.accounts).set({ status: 'disabled' }).where(eq(schema.accounts.siteId, site.id)).run();
    expect((await app.inject({ method: 'GET', url: url + '&view=management' })).statusCode).toBe(400);
    const management = await app.inject({ method: 'GET', url });
    expect(management.json()).toMatchObject({
      items: [{ status: 'abnormal', accountStatus: 'disabled', site: { status: 'active' } }],
    });
  });

  it('先按站点筛选再计算 OAuth 分页总数和偏移', async () => {
    const target = await db.insert(schema.sites).values({
      name: 'first', url: 'https://first.example.test', platform: 'claude',
    }).returning().get();
    const other = await db.insert(schema.sites).values({
      name: 'other', url: 'https://other.example.test', platform: 'codex',
    }).returning().get();
    for (const [siteId, username, oauthProvider] of [
      [target.id, 'chosen', 'claude'], [target.id, 'key', null], [other.id, 'other', 'codex'],
    ]) {
      await db.insert(schema.accounts).values({ siteId, username, oauthProvider, accessToken: 'sample' }).run();
    }
    const result = await app.inject({ method: 'GET', url: `/api/oauth/connections?siteId=${target.id}&limit=1` });
    expect(result.statusCode).toBe(200);
    expect(result.json()).toMatchObject({ total: 1, items: [{ siteId: target.id, provider: 'claude' }] });
    const invalid = await app.inject({ method: 'GET', url: '/api/oauth/connections?siteId=1abc' });
    expect(invalid.statusCode).toBe(400);
  });

  it('supports beforeId cursor pagination and accountId lookup on GET /api/oauth/connections', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'OAuth Cursor Site',
      url: 'https://cursor.example.com',
      platform: 'codex',
    }).returning().get();

    const a1 = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'oauth-cursor-1',
      accessToken: 'tok-1',
      oauthProvider: 'codex',
    }).returning().get();
    const a2 = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'oauth-cursor-2',
      accessToken: 'tok-2',
      oauthProvider: 'codex',
    }).returning().get();
    const a3 = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'oauth-cursor-3',
      accessToken: 'tok-3',
      oauthProvider: 'codex',
    }).returning().get();

    const page1 = await app.inject({
      method: 'GET',
      url: '/api/oauth/connections?limit=1',
    });
    expect(page1.statusCode).toBe(200);
    expect(page1.json().items.map((item: { accountId: number }) => item.accountId)).toEqual([a3.id]);

    // Simulate concurrent deletion of a3 before fetching page 2 with beforeId=a3.id
    await db.delete(schema.accounts).where(eq(schema.accounts.id, a3.id)).run();

    const page2 = await app.inject({
      method: 'GET',
      url: `/api/oauth/connections?limit=1&beforeId=${a3.id}`,
    });
    expect(page2.statusCode).toBe(200);
    expect(page2.json().items.map((item: { accountId: number }) => item.accountId)).toEqual([a2.id]);

    const single = await app.inject({
      method: 'GET',
      url: `/api/oauth/connections?accountId=${a1.id}`,
    });
    expect(single.statusCode).toBe(200);
    expect(single.json().items.map((item: { accountId: number }) => item.accountId)).toEqual([a1.id]);

    const bad = await app.inject({
      method: 'GET',
      url: '/api/oauth/connections?beforeId=abc',
    });
    expect(bad.statusCode).toBe(400);
  });
});
