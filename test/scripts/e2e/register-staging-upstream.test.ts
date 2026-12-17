import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { parseArgs, registerStagingUpstream, siteBody } from './register-staging-upstream.mjs';

describe('staging upstream registration helper', () => {
  it('builds a loopback site and does not write a seed', () => {
    expect(siteBody('http://127.0.0.1:9', 'metapi-staging-mock')).toMatchObject({
      url: 'http://127.0.0.1:9',
      platform: 'openai',
    });
    expect(siteBody('http://127.0.0.1:9', 'metapi-staging-mock', 'claude')).toMatchObject({ platform: 'claude' });
    expect(() => siteBody('http://127.0.0.1:9', 'metapi-staging-mock', ' ')).toThrow(/--platform/);
    expect(() => siteBody('https://example.com', 'metapi-staging-mock')).toThrow(/loopback/);
    const source = readFileSync(new URL('./register-staging-upstream.mjs', import.meta.url), 'utf8');
    expect(source).not.toContain('defaultSiteSeedService');
    expect(source).not.toContain('hub.db');
  });

  it('registers a site, account, and route refresh without logging the admin token', async () => {
    const token = 'admin-token-should-not-appear';
    const calls: string[] = [];
    const created = await registerStagingUpstream({
      base: 'http://127.0.0.1:4100',
      upstream: 'http://127.0.0.1:9',
      platform: 'new-api',
      token,
      fetchImpl: async (url: string, init: { headers: Record<string, string>; body: string }) => {
        calls.push(`${url} ${init.body}`);
        expect(init.headers.authorization).toBe(`Bearer ${token}`);
        if (url.endsWith('/api/sites')) return { status: 200, text: async () => JSON.stringify({ id: 7 }) };
        if (url.endsWith('/api/accounts')) return { status: 200, text: async () => JSON.stringify({ id: 8 }) };
        return { status: 200, text: async () => JSON.stringify({ success: true }) };
      },
    });
    expect(created).toMatchObject({ siteId: 7, accountId: 8, platform: 'new-api', upstream: 'http://127.0.0.1:9' });
    expect(calls[0]).toContain('/api/sites');
    expect(calls[0]).toContain('"platform":"new-api"');
    expect(calls[1]).toContain('"siteId":7');
    expect(calls[2]).toContain('/api/routes/rebuild');
    expect(JSON.stringify(created)).not.toContain(token);
  });

  it('rejects a non-loopback base before any request', async () => {
    let calls = 0;
    await expect(registerStagingUpstream({
      base: 'https://example.com',
      upstream: 'http://127.0.0.1:9',
      token: 'admin-token-should-not-appear',
      fetchImpl: async () => {
        calls += 1;
        return { status: 200, text: async () => '{}' };
      },
    })).rejects.toThrow(/loopback --base/);
    expect(calls).toBe(0);
  });

  it('rejects missing --platform values before consuming another option and defaults when omitted', () => {
    expect(() => parseArgs(['--upstream', 'http://127.0.0.1:9', '--platform', '--dry-run'])).toThrow(/--platform requires a value/);
    expect(() => parseArgs(['--upstream', 'http://127.0.0.1:9', '--dry-run', '--platform'])).toThrow(/--platform requires a value/);
    expect(parseArgs(['--upstream', 'http://127.0.0.1:9', '--dry-run'])).toMatchObject({ platform: 'openai', dryRun: true });
  });
});
