import Fastify from 'fastify';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createRateLimitCheck, createRateLimitGuard, resetRequestRateLimitStore } from './requestRateLimit.js';

describe('request rate limits', () => {
  let now = 0;
  beforeEach(() => {
    resetRequestRateLimitStore();
    now = 1_000;
    vi.spyOn(Date, 'now').mockImplementation(() => now);
  });
  afterEach(() => { resetRequestRateLimitStore(); vi.restoreAllMocks(); });

  it('starts the window on the first recorded failure and counts concurrent completions together', () => {
    const check = createRateLimitCheck({ bucket: 'test', max: 2, windowMs: 1_000 });
    const first = check('192.0.2.1');
    const second = check('192.0.2.1');
    if (!first.allowed || !second.allowed) throw new Error('expected both attempts to be admitted');
    now += 900;
    second.record();
    first.record();
    now += 100;
    expect(check('192.0.2.1')).toEqual({ allowed: false, retryAfterSec: 1 });
    now += 900;
    expect(check('192.0.2.1').allowed).toBe(true);
  });

  it.each([
    ['::ffff:192.0.2.1', '192.0.2.1', '192.0.2.2'],
    ['0:0:0:0:0:ffff:c000:0201', '192.0.2.1', '::ffff:192.0.2.2'],
    ['::1', '127.0.0.1', '::2'],
    ['2001:0DB8::1', '2001:db8:0:0:1:2:3:4', '2001:db8:0:1::1'],
    ['2001:db8::42:1', '2001:db8::abcd', '2001:db8:42::1'],
  ])('shares a budget for %s and %s, separate from %s', (first, same, other) => {
    const check = createRateLimitCheck({ bucket: 'test', max: 1, windowMs: 1_000 });
    const attempt = check(first);
    if (attempt.allowed) attempt.record();
    expect(check(same).allowed).toBe(false);
    expect(check(other).allowed).toBe(true);
  });

  it('reclaims expired windows before evicting the oldest active window at capacity', () => {
    const check = createRateLimitCheck({ bucket: 'test', max: 1, windowMs: 60_000 });
    const short = createRateLimitCheck({ bucket: 'short', max: 1, windowMs: 100 });
    const record = (result: ReturnType<typeof check>) => {
      if (!result.allowed) throw new Error('unexpected duplicate entry');
      result.record();
    };
    record(check('192.0.2.1'));
    record(short('192.0.2.2'));
    for (let i = 0; i < 49_998; i++) record(check(`198.18.${i >> 8}.${i & 255}`));
    now += 100;
    record(check('192.0.2.3'));
    expect(check('192.0.2.1').allowed).toBe(false);
    record(check('192.0.2.4'));
    expect(check('192.0.2.1').allowed).toBe(true);
    expect(check('198.18.0.0').allowed).toBe(false);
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
