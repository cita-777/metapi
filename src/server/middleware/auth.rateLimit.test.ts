import Fastify, { type FastifyInstance } from 'fastify';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { config } from '../config.js';
import { authMiddleware, proxyAuthMiddleware } from './auth.js';
import { createAdminAuthHook } from './apiPath.js';
import { resetRequestRateLimitStore } from './requestRateLimit.js';

const { authorize, consume } = vi.hoisted(() => ({ authorize: vi.fn(), consume: vi.fn() }));
vi.mock('../services/downstreamApiKeyService.js', () => ({
  authorizeDownstreamToken: authorize,
  consumeManagedKeyRequest: consume,
}));

const invalidKey = { ok: false, statusCode: 403, error: 'Invalid API key', reason: 'invalid' };
const validKey = { ok: true, source: 'global', token: 'valid-proxy-key', key: null };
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

  it('limits missing and invalid admin credentials before route handlers and restores the window', async () => {
    for (let i = 0; i < 60; i += 1) {
      const response = await app.inject({
        url: '/api/ping',
        headers: i % 2 === 0 ? {} : { authorization: 'Bearer invalid' },
      });
      expect(response.statusCode).toBe(i % 2 === 0 ? 401 : 403);
    }
    now += 10_000;
    const blocked = await app.inject('/api/ping');
    expect(blocked.statusCode).toBe(429);
    expect(blocked.headers['retry-after']).toBe('50');
    expect(blocked.json()).toEqual({ error: expect.stringContaining('authentication') });
    now += 50_000;
    expect((await app.inject('/api/ping')).statusCode).toBe(401);
  });

  it('keeps admin and proxy budgets separate and stops blocked proxy lookups', async () => {
    for (let i = 0; i < 60; i += 1) await app.inject('/api/ping');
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

  it('counts missing proxy credentials without consulting the database', async () => {
    for (let i = 0; i < 120; i += 1) expect((await app.inject('/v1/ping')).statusCode).toBe(401);
    expect((await app.inject('/v1/ping')).statusCode).toBe(429);
    expect(authorize).not.toHaveBeenCalled();
  });

  it('allows repeated successful authentication without clearing previous failures', async () => {
    for (let i = 0; i < 59; i += 1) await app.inject('/api/ping');
    for (let i = 0; i < 119; i += 1) await app.inject('/v1/ping');
    authorize.mockResolvedValue(validKey);
    for (let i = 0; i < 150; i += 1) {
      expect((await app.inject({ url: '/api/ping', headers: { authorization: 'Bearer valid-admin-token' } })).statusCode).toBe(200);
      expect((await app.inject({ url: '/v1/ping', headers: { 'x-goog-api-key': 'valid-proxy-key' } })).statusCode).toBe(200);
    }
    expect((await app.inject('/api/ping')).statusCode).toBe(401);
    expect((await app.inject('/api/ping')).statusCode).toBe(429);
    expect((await app.inject('/v1/ping')).statusCode).toBe(401);
    expect((await app.inject('/v1/ping')).statusCode).toBe(429);
  });

  it('ignores spoofed forwarding headers and separates clients behind a trusted proxy', async () => {
    for (let i = 0; i < 60; i += 1) {
      await app.inject({ url: '/api/ping', remoteAddress: '203.0.113.1', headers: { 'x-forwarded-for': `198.51.100.${i}` } });
    }
    expect((await app.inject({ url: '/api/ping', remoteAddress: '203.0.113.1', headers: { 'x-forwarded-for': '127.0.0.1' } })).statusCode).toBe(429);
    config.trustedProxies = ['10.0.0.0/8'];
    for (let i = 0; i < 60; i += 1) {
      await app.inject({ url: '/api/ping', remoteAddress: '10.0.0.1', headers: { 'x-forwarded-for': '198.51.100.1' } });
    }
    expect((await app.inject({ url: '/api/ping', remoteAddress: '10.0.0.1', headers: { 'x-forwarded-for': '127.0.0.1, 198.51.100.1' } })).statusCode).toBe(429);
    expect((await app.inject({ url: '/api/ping', remoteAddress: '10.0.0.1', headers: { 'x-forwarded-for': '198.51.100.2' } })).statusCode).toBe(401);
  });

  it('reserves capacity before asynchronous authorization to bound concurrent invalid lookups', async () => {
    const releases: Array<() => void> = [];
    authorize.mockImplementation(() => new Promise((resolve) => releases.push(() => resolve(invalidKey))));
    const requests = Array.from({ length: 125 }, () => app.inject({
      url: '/v1/ping', headers: { 'x-api-key': 'invalid' },
    }).then((response) => response.statusCode));
    try {
      await vi.waitFor(() => expect(authorize).toHaveBeenCalledTimes(120));
    } finally {
      releases.forEach((release) => release());
    }
    const responses = await Promise.all(requests);
    expect(responses.filter((status) => status === 403)).toHaveLength(120);
    expect(responses.filter((status) => status === 429)).toHaveLength(5);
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
