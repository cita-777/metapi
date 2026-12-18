import type { IncomingMessage } from 'node:http';
import Fastify, { type FastifyInstance } from 'fastify';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { config } from '../config.js';
import { authMiddleware, authorizeProxyRequest, proxyAuthMiddleware } from './auth.js';
import { createAdminAuthHook } from './apiPath.js';
import { resetRequestRateLimitStore } from './requestRateLimit.js';

const { authorize, consume } = vi.hoisted(() => ({ authorize: vi.fn(), consume: vi.fn() }));
vi.mock('../services/downstreamApiKeyService.js', () => ({
  authorizeDownstreamToken: authorize,
  consumeManagedKeyRequest: consume,
}));

const invalidKey = { ok: false, statusCode: 403, error: 'Invalid API key', reason: 'invalid' };
const validKey = { ok: true, source: 'global', token: 'valid-proxy-key', key: null };
const invalidAdmin = { url: '/api/ping', headers: { authorization: 'Bearer invalid' } };
const invalidProxy = { url: '/v1/ping', headers: { 'x-api-key': 'invalid' } };

function proxyRequest(remoteAddress = '192.0.2.1') {
  return { headers: {}, socket: { remoteAddress } } as IncomingMessage;
}

const originalConfig = {
  authToken: config.authToken,
  adminIpAllowlist: config.adminIpAllowlist,
  trustedProxies: config.trustedProxies,
};

describe('authentication admission limits', () => {
  let app: FastifyInstance;
  let now: number;

  beforeEach(async () => {
    resetRequestRateLimitStore();
    now = 1_000_000;
    vi.spyOn(Date, 'now').mockImplementation(() => now);
    config.authToken = 'valid-admin-token';
    config.adminIpAllowlist = [];
    config.trustedProxies = [];
    authorize.mockReset().mockResolvedValue(invalidKey);
    consume.mockReset().mockResolvedValue(undefined);
    app = Fastify();
    app.addHook('onRequest', createAdminAuthHook(authMiddleware, () => false));
    app.get('/api/ping', async () => ({ ok: true }));
    await app.register(async (proxy) => {
      proxy.addHook('onRequest', proxyAuthMiddleware);
      proxy.get('/v1/ping', async () => ({ ok: true }));
    });
  });

  afterEach(async () => {
    await app.close();
    Object.assign(config, originalConfig);
    resetRequestRateLimitStore();
    vi.restoreAllMocks();
  });

  it('limits mismatched admin tokens and restores the window', async () => {
    for (let i = 0; i < 60; i += 1) {
      expect((await app.inject(invalidAdmin)).statusCode).toBe(403);
    }
    now += 10_000;
    const blocked = await app.inject(invalidAdmin);
    expect(blocked.statusCode).toBe(429);
    expect(blocked.headers['retry-after']).toBe('50');
    expect(blocked.json()).toEqual({ error: expect.stringContaining('authentication') });
    now += 50_000;
    expect((await app.inject(invalidAdmin)).statusCode).toBe(403);
  });

  it('treats an empty admin Authorization header as missing', async () => {
    const response = await app.inject({ url: '/api/ping', headers: { authorization: '' } });
    expect(response.statusCode).toBe(401);
    expect(response.json()).toEqual({ error: 'Missing Authorization header' });
  });

  it('does not charge missing admin credentials or IP allowlist rejections', async () => {
    for (let i = 0; i < 61; i++) expect((await app.inject('/api/ping')).statusCode).toBe(401);
    config.adminIpAllowlist = ['192.0.2.5'];
    for (let i = 0; i < 61; i++) expect((await app.inject(invalidAdmin)).statusCode).toBe(403);
    config.adminIpAllowlist = [];
    const response = await app.inject({ url: '/api/ping', headers: { authorization: 'Bearer valid-admin-token' } });
    expect(response.statusCode).toBe(200);
  });

  it('keeps admin and proxy budgets separate and stops blocked proxy lookups', async () => {
    for (let i = 0; i < 60; i += 1) await app.inject(invalidAdmin);
    expect((await app.inject(invalidAdmin)).statusCode).toBe(429);
    for (let i = 0; i < 120; i += 1) {
      const response = await app.inject({ url: '/v1/ping', headers: { 'x-api-key': `invalid-${i}` } });
      expect(response.statusCode).toBe(403);
    }
    const blocked = await app.inject({ url: '/v1/ping', headers: { authorization: 'Bearer another-key' } });
    expect(blocked.statusCode).toBe(429);
    expect(blocked.headers['retry-after']).toBe('60');
    expect(authorize).toHaveBeenCalledTimes(120);
    expect(consume).not.toHaveBeenCalled();
  });

  it('does not look up or charge missing proxy credentials', async () => {
    for (let i = 0; i < 121; i += 1) expect((await app.inject('/v1/ping')).statusCode).toBe(401);
    expect(authorize).not.toHaveBeenCalled();
    expect((await app.inject(invalidProxy)).statusCode).toBe(403);
  });

  it.each([
    { source: 'x-api-key', url: '/v1/ping', headers: { 'x-api-key': validKey.token } },
    { source: 'x-goog-api-key', url: '/v1/ping', headers: { 'x-goog-api-key': validKey.token } },
    { source: 'key query', url: `/v1/ping?key=${validKey.token}`, headers: {} },
  ])('falls back to $source when Authorization is empty', async ({ url, headers }) => {
    authorize.mockResolvedValueOnce(validKey);
    const response = await app.inject({ url, headers: { authorization: '', ...headers } });
    expect(response.statusCode).toBe(200);
    expect(authorize).toHaveBeenCalledExactlyOnceWith(validKey.token);
  });

  it('rejects an empty Authorization header without another proxy credential', async () => {
    const response = await app.inject({ url: '/v1/ping', headers: { authorization: '' } });
    expect(response.statusCode).toBe(401);
    expect(authorize).not.toHaveBeenCalled();
  });

  it.each(['Bearer', 'Bearer '])('treats %j as missing without spending the proxy budget', async (authorization) => {
    for (let i = 0; i < 121; i++) {
      const response = await app.inject({ url: '/v1/ping', headers: { authorization } });
      expect(response.statusCode).toBe(401);
    }
    const mixed = await app.inject({
      url: '/v1/ping?key=query', headers: { authorization, 'x-api-key': 'other', 'x-goog-api-key': 'another' },
    });
    expect(mixed.statusCode).toBe(401);
    expect(authorize).not.toHaveBeenCalled();
    authorize.mockResolvedValueOnce(validKey);
    const valid = await app.inject({ url: '/v1/ping', headers: { 'x-api-key': validKey.token } });
    expect(valid.statusCode).toBe(200);
    expect(authorize).toHaveBeenCalledExactlyOnceWith(validKey.token);
  });

  it('keeps earlier failures across successful authentication and stops blocked lookups', async () => {
    for (let i = 0; i < 59; i++) await app.inject(invalidAdmin);
    for (let i = 0; i < 119; i++) await app.inject(invalidProxy);
    authorize.mockResolvedValueOnce(validKey);
    expect((await app.inject({ url: '/api/ping', headers: { authorization: 'Bearer valid-admin-token' } })).statusCode).toBe(200);
    expect((await app.inject({ url: '/v1/ping', headers: { 'x-goog-api-key': 'valid-proxy-key' } })).statusCode).toBe(200);
    expect((await app.inject(invalidAdmin)).statusCode).toBe(403);
    expect((await app.inject(invalidAdmin)).statusCode).toBe(429);
    expect((await app.inject(invalidProxy)).statusCode).toBe(403);
    expect((await app.inject(invalidProxy)).statusCode).toBe(429);
    expect(authorize).toHaveBeenCalledTimes(121);
  });

  it('ignores untrusted forwarding headers and separates clients behind a trusted proxy', async () => {
    const attempt = (remoteAddress: string, forwarded: string) => app.inject({
      url: '/api/ping', remoteAddress, headers: { ...invalidAdmin.headers, 'x-forwarded-for': forwarded },
    });
    for (let i = 0; i < 60; i++) await attempt('203.0.113.1', `198.51.100.${i}`);
    expect((await attempt('203.0.113.1', '127.0.0.1')).statusCode).toBe(429);
    config.trustedProxies = ['192.0.2.0/24'];
    for (let i = 0; i < 60; i++) await attempt('192.0.2.10', '198.51.100.1');
    expect((await attempt('192.0.2.10', '127.0.0.1, 198.51.100.1')).statusCode).toBe(429);
    expect((await attempt('192.0.2.10', '198.51.100.2')).statusCode).toBe(403);
  });

  it('admits 200 simultaneous valid requests during asynchronous authorization', async () => {
    const gate = Promise.withResolvers<typeof validKey>();
    authorize.mockReturnValue(gate.promise);
    const pending = Array.from({ length: 200 }, () => authorizeProxyRequest(proxyRequest(), validKey.token));
    expect(authorize).toHaveBeenCalledTimes(200);
    gate.resolve(validKey);
    const results = await Promise.all(pending);
    expect(results.filter((result) => result.ok)).toHaveLength(200);
    expect(authorize).toHaveBeenCalledTimes(200);
  });

  it.each(['disabled', 'expired', 'over_cost', 'over_requests'])(
    'does not block a different key sharing the IP after 120 %s responses',
    async (reason) => {
      authorize.mockResolvedValue({ ok: false, statusCode: 403, reason, error: reason });
      for (let i = 0; i < 120; i++) {
        const result = await authorizeProxyRequest(proxyRequest(), 'known-key');
        expect(result).toMatchObject({ ok: false, reason });
      }
      authorize.mockResolvedValueOnce(validKey);
      expect(await authorizeProxyRequest(proxyRequest(), validKey.token)).toEqual(validKey);
    },
  );

  it('shares one failure budget across 300 addresses of a /64 and isolates the next prefix', async () => {
    const statuses: number[] = [];
    for (let i = 1; i <= 300; i++) {
      const request = proxyRequest(`2001:db8:1:2::${i.toString(16)}`);
      const result = await authorizeProxyRequest(request, 'unknown');
      if (!result.ok) statuses.push(result.statusCode);
    }
    expect(statuses.filter((status) => status === 429)).toHaveLength(180);
    expect(authorize).toHaveBeenCalledTimes(120);
    authorize.mockResolvedValueOnce(validKey);
    expect(await authorizeProxyRequest(proxyRequest('2001:db8:1:3::1'), validKey.token)).toEqual(validKey);
  });

  it('does not charge database failures to the client authentication budget', async () => {
    authorize.mockRejectedValue(new Error('database unavailable'));
    for (let i = 0; i < 121; i += 1) {
      expect((await app.inject({ url: '/v1/ping', headers: { 'x-api-key': 'key' } })).statusCode).toBe(500);
    }
    authorize.mockResolvedValue(validKey);
    expect((await app.inject({ url: '/v1/ping', headers: { 'x-api-key': 'key' } })).statusCode).toBe(200);
  });
});
