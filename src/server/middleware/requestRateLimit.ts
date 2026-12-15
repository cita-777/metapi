import type { FastifyReply, FastifyRequest } from 'fastify';
import { getRequestClientIp, normalizeIp } from './clientIp.js';

type RateLimitOptions = {
  bucket: string;
  max: number;
  windowMs: number;
  message?: string;
};

type RateLimitEntry = {
  count: number;
  resetAt: number;
};

type RateLimitReservation =
  | { allowed: true; release: () => void }
  | { allowed: false; retryAfterSec: number };

const DEFAULT_MESSAGE = '请求过于频繁，请稍后再试';
const rateLimitStore = new Map<string, RateLimitEntry>();
let nextPruneAt = 0;

function pruneExpiredEntries(nowMs: number): void {
  if (nowMs < nextPruneAt) return;
  nextPruneAt = nowMs + 1_000;
  for (const [key, entry] of rateLimitStore.entries()) {
    if (entry.resetAt > nowMs) continue;
    rateLimitStore.delete(key);
  }
}

export function resetRequestRateLimitStore(): void {
  rateLimitStore.clear();
  nextPruneAt = 0;
}

export function createRateLimitReservation(options: RateLimitOptions) {
  return function reserve(clientIp: string): RateLimitReservation {
    const nowMs = Date.now();
    pruneExpiredEntries(nowMs);
    const ip = normalizeIp(clientIp) || 'unknown';
    const key = `${options.bucket}:${ip === '::1' ? '127.0.0.1' : ip}`;
    let current = rateLimitStore.get(key);
    if (!current || current.resetAt <= nowMs) {
      current = {
        count: 0,
        resetAt: nowMs + options.windowMs,
      };
      rateLimitStore.set(key, current);
    }
    if (current.count >= options.max) {
      return { allowed: false, retryAfterSec: Math.max(1, Math.ceil((current.resetAt - nowMs) / 1000)) };
    }

    // 在异步鉴权开始前计入额度，避免并发请求同时绕过检查。
    const reservedEntry = current;
    reservedEntry.count += 1;
    let released = false;
    return {
      allowed: true,
      release() {
        // 只返还本次预占，迟到的成功响应不能影响下一时间窗口。
        if (released || rateLimitStore.get(key) !== reservedEntry) return;
        released = true;
        reservedEntry.count -= 1;
        if (reservedEntry.count === 0) rateLimitStore.delete(key);
      },
    };
  };
}

export function createRateLimitGuard(options: RateLimitOptions) {
  const reserve = createRateLimitReservation(options);
  const message = options.message || DEFAULT_MESSAGE;
  return async function rateLimitGuard(request: FastifyRequest, reply: FastifyReply) {
    const reservation = reserve(getRequestClientIp(request));
    if (!reservation.allowed) {
      reply
        .code(429)
        .header('retry-after', String(reservation.retryAfterSec))
        .send({ success: false, message });
    }
  };
}
