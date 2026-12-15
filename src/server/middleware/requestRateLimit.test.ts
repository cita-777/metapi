import Fastify from 'fastify';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createRateLimitGuard, createRateLimitReservation, resetRequestRateLimitStore } from './requestRateLimit.js';

describe('request rate limit reservations', () => {
  let now = 0;
  beforeEach(() => {
    resetRequestRateLimitStore();
    now = 1_000;
    vi.spyOn(Date, 'now').mockImplementation(() => now);
  });
  afterEach(() => { resetRequestRateLimitStore(); vi.restoreAllMocks(); });

  it('does not refund a new window when old authentication completes late or twice', () => {
    const reserve = createRateLimitReservation({ bucket: 'test', max: 1, windowMs: 1_000 });
    const oldAttempt = reserve('::ffff:192.0.2.1');
    expect(oldAttempt.allowed).toBe(true);
    expect(reserve('192.0.2.1').allowed).toBe(false);
    now += 1_000;
    const newAttempt = reserve('192.0.2.1');
    expect(newAttempt.allowed).toBe(true);
    if (oldAttempt.allowed) oldAttempt.release();
    expect(reserve('192.0.2.1').allowed).toBe(false);
    if (newAttempt.allowed) { newAttempt.release(); newAttempt.release(); }
    expect(reserve('192.0.2.1').allowed).toBe(true);
    expect(reserve('192.0.2.1').allowed).toBe(false);
  });

  it('preserves the existing route limiter status, envelope and expiry', async () => {
    const app = Fastify();
    app.get('/limited', { preHandler: createRateLimitGuard({ bucket: 'route', max: 2, windowMs: 2_000 }) }, async () => ({ ok: true }));
    try {
      expect((await app.inject('/limited')).statusCode).toBe(200);
      expect((await app.inject('/limited')).statusCode).toBe(200);
      const blocked = await app.inject('/limited');
      expect(blocked.statusCode).toBe(429);
      expect(blocked.headers['retry-after']).toBe('2');
      expect(blocked.json()).toEqual({ success: false, message: '请求过于频繁，请稍后再试' });
      now += 2_000;
      expect((await app.inject('/limited')).statusCode).toBe(200);
    } finally { await app.close(); }
  });
});
