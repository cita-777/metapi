import '../test-fixtures/isolatedDb.js';
import { describe, expect, it } from 'vitest';
import { extractClientIp, isIpAllowed } from './auth.js';

describe('auth middleware IP helpers', () => {
  it('uses the socket peer and ignores forwarded headers when no proxy is trusted', () => {
    expect(extractClientIp('::ffff:10.0.0.1', '198.51.100.7, 203.0.113.2', [])).toBe('10.0.0.1');
    expect(extractClientIp('203.0.113.50', ['198.51.100.7'], [])).toBe('203.0.113.50');
  });

  it('ignores forwarded headers when the peer is not a trusted proxy', () => {
    expect(extractClientIp('203.0.113.50', '127.0.0.1', ['10.0.0.0/8'])).toBe('203.0.113.50');
    expect(isIpAllowed(extractClientIp('203.0.113.50', '127.0.0.1', ['10.0.0.0/8']), ['127.0.0.1'])).toBe(false);
  });

  it('resolves the nearest untrusted hop when the peer is a trusted proxy', () => {
    expect(extractClientIp('::ffff:10.0.0.1', '198.51.100.7', ['10.0.0.0/8'])).toBe('198.51.100.7');
    // Client-supplied entries left of the hop added by the trusted proxy are not believed.
    expect(extractClientIp('10.0.0.1', '127.0.0.1, 198.51.100.7', ['10.0.0.0/8'])).toBe('198.51.100.7');
    expect(extractClientIp('10.0.0.1', '198.51.100.7, 10.0.0.2', ['10.0.0.0/8'])).toBe('198.51.100.7');
    expect(extractClientIp('10.0.0.1', undefined, ['10.0.0.0/8'])).toBe('10.0.0.1');
    expect(extractClientIp('10.0.0.1', 'not-an-ip', ['10.0.0.0/8'])).toBe('10.0.0.1');
  });

  it('allows request when allowlist is empty', () => {
    expect(isIpAllowed('203.0.113.8', [])).toBe(true);
  });

  it('rejects non-allowlisted IP when allowlist is configured', () => {
    expect(isIpAllowed('203.0.113.8', ['203.0.113.9'])).toBe(false);
    expect(isIpAllowed('203.0.113.9', ['203.0.113.9'])).toBe(true);
  });

  it('matches ipv4 CIDR ranges in the allowlist', () => {
    expect(isIpAllowed('8.8.8.8', ['8.8.8.0/24'])).toBe(true);
    expect(isIpAllowed('8.8.9.8', ['8.8.8.0/24'])).toBe(false);
    expect(isIpAllowed('8.8.8.8', ['8.8.0.0/16'])).toBe(true);
  });

  it('accepts IPv6 CIDRs for a trusted proxy and its administrator client', () => {
    const proxies = ['2001:db8:42::/64'];
    const administrators = ['2001:db8:10::/64'];
    const client = extractClientIp('2001:db8:42::5', '2001:db8:10::9', proxies);
    expect(client).toBe('2001:db8:10::9');
    expect(isIpAllowed(client, administrators)).toBe(true);
    expect(isIpAllowed('2001:db8:11::9', administrators)).toBe(false);
  });

  it('checks canonical addresses and CIDR bounds within the same family', () => {
    expect(isIpAllowed('2001:0db8::1', ['2001:db8::1'])).toBe(true);
    expect(isIpAllowed('::1', ['::1/128'])).toBe(true);
    expect(isIpAllowed('::1', ['127.0.0.1/32'])).toBe(true);
    expect(isIpAllowed('192.0.2.1', ['::/0'])).toBe(false);
    expect(isIpAllowed('2001:db8::1', ['0.0.0.0/0'])).toBe(false);
    expect(isIpAllowed('2001:db8::1', ['2001:db8::/129'])).toBe(false);
  });

  it('ignores malformed CIDR entries instead of matching unexpectedly', () => {
    expect(isIpAllowed('8.8.8.8', ['8.8.8.0/99'])).toBe(false);
    expect(isIpAllowed('8.8.8.8', ['not-an-ip/24'])).toBe(false);
  });
});

it('preserves IPv4 proxy forwarding when the exact trusted loopback is IPv6', () => {
  const client = extractClientIp('127.0.0.1', '198.51.100.7', ['::1']);
  expect(client).toBe('198.51.100.7');
  expect(isIpAllowed(client, ['127.0.0.1'])).toBe(false);
});
