import type { IncomingMessage } from 'node:http';
import { BlockList, isIP } from 'node:net';
import type { FastifyRequest } from 'fastify';
import { config } from '../config.js';

type ParsedAllowlistEntry = {
  address: string;
  family: 'ipv4' | 'ipv6';
  prefix: number | null;
};

export function normalizeIp(rawIp: string | null | undefined): string {
  const ip = (rawIp || '').trim();
  const mapped = /^::ffff:(.+)$/i.exec(ip);
  return mapped && isIP(mapped[1]) === 4 ? mapped[1] : ip;
}

function parseAllowlistEntry(rawEntry: string): ParsedAllowlistEntry | null {
  const [host, prefixText, extra] = rawEntry.trim().split('/');
  const address = normalizeIp(host);
  const version = isIP(address);
  if (version === 0 || extra !== undefined) return null;
  const family = version === 4 ? 'ipv4' : 'ipv6';

  if (prefixText === undefined) return { address, family, prefix: null };
  if (!/^\d+$/.test(prefixText.trim())) return null;

  const prefix = Number(prefixText);
  if (prefix > (family === 'ipv4' ? 32 : 128)) return null;
  return { address, family, prefix };
}

export function findInvalidIpAllowlistEntries(allowlist: string[]): string[] {
  return allowlist.filter((item) => parseAllowlistEntry(item) === null);
}

function joinHeaderValues(value: string | string[] | undefined): string {
  if (Array.isArray(value)) return value.filter((item) => item && item.trim().length > 0).join(',');
  return typeof value === 'string' ? value : '';
}

/**
 * Resolve the client IP. Forwarded headers are only honored when the direct
 * socket peer is a configured trusted proxy; the chain is then walked from the
 * right, skipping trusted hops, so a client cannot prepend a spoofed address.
 */
export function extractClientIp(
  remoteIp: string | null | undefined,
  xForwardedFor?: string | string[] | undefined,
  trustedProxies: string[] = config.trustedProxies,
): string {
  const peerIp = normalizeIp(remoteIp);
  if (trustedProxies.length === 0) return peerIp;
  if (!peerIp || !isIpAllowed(peerIp, trustedProxies)) return peerIp;

  const forwardedChain = joinHeaderValues(xForwardedFor)
    .split(',')
    .map((item) => normalizeIp(item))
    .filter((item) => item.length > 0);

  let clientIp = peerIp;
  for (let i = forwardedChain.length - 1; i >= 0; i -= 1) {
    const hop = forwardedChain[i];
    if (isIP(hop) === 0) break;
    clientIp = hop;
    if (!isIpAllowed(hop, trustedProxies)) break;
  }
  return clientIp;
}

export function isIpAllowed(clientIp: string, allowlist: string[]): boolean {
  if (allowlist.length === 0) return true;
  const address = normalizeIp(clientIp);
  const version = isIP(address);
  if (version === 0) return false;

  const ipv4 = new BlockList();
  const ipv6 = new BlockList();
  for (const item of allowlist) {
    const entry = parseAllowlistEntry(item);
    if (!entry) continue;
    const rules = entry.family === 'ipv4' ? ipv4 : ipv6;
    if (entry.prefix === null) {
      rules.addAddress(entry.address, entry.family);
    } else {
      rules.addSubnet(entry.address, entry.prefix, entry.family);
    }
  }
  if (version === 4) return ipv4.check(address, 'ipv4') || (address === '127.0.0.1' && allowlist.some((item) => item.trim() === '::1'));
  // Older configurations use the IPv4 loopback for both loopback families.
  return ipv6.check(address, 'ipv6') || (address === '::1' && ipv4.check('127.0.0.1', 'ipv4'));
}

export function getRequestClientIp(request: FastifyRequest | IncomingMessage): string {
  const peerIp = request.socket.remoteAddress ?? ('ip' in request ? request.ip : undefined);
  return extractClientIp(peerIp, request.headers['x-forwarded-for']);
}
