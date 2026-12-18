import { isIPv6, SocketAddress } from 'node:net';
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

type RateLimitCheck =
  | { allowed: true; record: () => void }
  | { allowed: false; retryAfterSec: number };

const DEFAULT_MESSAGE = '请求过于频繁，请稍后再试';
const MAX_ENTRIES = 50_000;
const windows = new Map<number, Map<string, RateLimitEntry>>();

// 只对限流键聚合网段，可信代理和白名单仍使用原始客户端地址。
export function rateLimitClientKey(clientIp: string): string {
  const ip = normalizeIp(clientIp) || 'unknown';
  if (!isIPv6(ip)) return ip;
  const canonical = new SocketAddress({ family: 'ipv6', address: ip.split('%')[0] }).address;
  if (canonical === '::1') return '127.0.0.1';
  const mapped = normalizeIp(canonical);
  if (mapped !== canonical) return mapped;

  const [left, right] = canonical.split('::');
  const parts = left ? left.split(':') : [];
  if (right !== undefined) {
    const tail = right ? right.split(':') : [];
    parts.push(...Array(8 - parts.length - tail.length).fill('0'), ...tail);
  }
  return `${parts.slice(0, 4).join(':')}::/64`;
}

// 同一种窗口时长的记录按创建顺序到期，只需从各队列头部清理。
function makeRoom(nowMs: number): void {
  let entryCount = 0;
  let oldest: { entries: Map<string, RateLimitEntry>; key: string; startedAt: number } | undefined;
  for (const [windowMs, entries] of windows) {
    for (const [key, entry] of entries) {
      if (entry.resetAt > nowMs) {
        const startedAt = entry.resetAt - windowMs;
        if (!oldest || startedAt < oldest.startedAt) oldest = { entries, key, startedAt };
        break;
      }
      entries.delete(key);
    }
    entryCount += entries.size;
    if (entries.size === 0) windows.delete(windowMs);
  }
  if (entryCount >= MAX_ENTRIES && oldest) {
    oldest.entries.delete(oldest.key);
  }
}

export function resetRequestRateLimitStore(): void {
  windows.clear();
}

function recordAttempt(key: string, options: RateLimitOptions): void {
  const nowMs = Date.now();
  const existing = windows.get(options.windowMs);
  const current = existing?.get(key);
  if (current && current.resetAt > nowMs) {
    if (current.count < options.max) current.count++;
    return;
  }

  if (current) existing?.delete(key);
  makeRoom(nowMs);
  let entries = windows.get(options.windowMs);
  if (!entries) {
    entries = new Map();
    windows.set(options.windowMs, entries);
  }
  entries.set(key, { count: 1, resetAt: nowMs + options.windowMs });
}

export function createRateLimitCheck(options: RateLimitOptions) {
  return function check(clientIp: string): RateLimitCheck {
    const nowMs = Date.now();
    const key = `${options.bucket}:${rateLimitClientKey(clientIp)}`;
    const current = windows.get(options.windowMs)?.get(key);
    if (current && current.resetAt > nowMs && current.count >= options.max) {
      return { allowed: false, retryAfterSec: Math.ceil((current.resetAt - nowMs) / 1000) };
    }
    // 鉴权可能异步完成；在实际计数时再读取窗口，检查本身不占用额度。
    return { allowed: true, record: () => recordAttempt(key, options) };
  };
}

export function createRateLimitGuard(options: RateLimitOptions) {
  const check = createRateLimitCheck(options);
  const message = options.message || DEFAULT_MESSAGE;
  return async function rateLimitGuard(request: FastifyRequest, reply: FastifyReply) {
    const limit = check(getRequestClientIp(request));
    if (!limit.allowed) {
      reply
        .code(429)
        .header('retry-after', String(limit.retryAfterSec))
        .send({ success: false, message });
      return;
    }
    limit.record();
  };
}
