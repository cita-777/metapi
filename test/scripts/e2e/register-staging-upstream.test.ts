import { taskStream, taskFrame } from '../../../src/web/test-utils/taskEvents.js';
import { site } from '../../../src/web/v2g/src/testing/records.js';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { parseArgs, registerSiteAccount, registerStagingUpstream, siteBody } from './register-staging-upstream.mjs';

const createdSite = { status: 201, text: async () => JSON.stringify({ id: 7, checkinPreset: 'auto', initializationPresetId: null }) };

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
        if (url.endsWith('/api/sites')) return createdSite;
        if (url.endsWith('/api/accounts')) return accountReceipt(8);
        if (url.endsWith('/routes.refreshAndRebuild')) return Response.json({ result: { data: { taskId: 'rebuild', reused: true } } });
        return taskStream(taskFrame('rebuild', { status: 'running' }), taskFrame('rebuild'));
      },
    });
    expect(created).toMatchObject({ siteId: 7, accountId: 8, platform: 'new-api', upstream: 'http://127.0.0.1:9' });
    expect(calls[0]).toContain('/api/sites');
    expect(calls[0]).toContain('"platform":"new-api"');
    expect(calls[1]).toContain('"siteId":7');
    expect(calls[2]).toContain('/api/trpc/routes.refreshAndRebuild {}');
    expect(decodeURIComponent(calls[3]!)).toContain('/api/trpc/tasks.watch?input={"taskId":"rebuild"}');
    expect(calls).toHaveLength(4);
    expect(JSON.stringify(created)).not.toContain(token);
  });

  it.each([
    taskFrame('rebuild', { status: 'running' }), taskFrame('another'), taskFrame('rebuild').trim(),
    taskFrame('rebuild', { status: 'failed', error: 'sentinel' }),
  ])('任务未确认时停止，不能重新发起重建或泄露任务内容', async frame => {
    let writes = 0;
    await expect(registerStagingUpstream({
      base: 'http://127.0.0.1:4100', upstream: 'http://127.0.0.1:9', token: 'test',
      fetchImpl: async (url: string) => {
        if (url.endsWith('/api/sites')) return createdSite;
        if (url.endsWith('/routes.refreshAndRebuild')) {
          writes++;
          return Response.json({ result: { data: { taskId: 'rebuild', reused: false } } });
        }
        if (url.includes('tasks.watch')) return taskStream(frame);
        if (url.endsWith('/api/accounts')) return accountReceipt(1);
        throw new Error('Unexpected request');
      },
    })).rejects.toThrow(/^Could not confirm route refresh$/);
    expect(writes).toBe(1);
  });

  it('显式模型跳过模型发现，管理端错误不会带出凭据和响应正文', async () => {
    const calls: string[] = [];
    const apiKey = 'synthetic-registry-marker';
    const options = {
      base: 'http://127.0.0.1:4100', token: 'admin', site: siteBody('http://127.0.0.1:9', 'mock'),
      model: 'mock-chat',
      fetchImpl: async (url: string, init: { body: string }) => {
        calls.push(new URL(url).pathname);
        const body = JSON.parse(init.body);
        if (url.endsWith('/api/sites')) return createdSite;
        if (url.endsWith('/api/accounts')) expect(body).toMatchObject({ skipModelFetch: true, accessToken: apiKey });
        if (url.endsWith('/api/trpc/accounts.addModels')) {
          expect(body).toEqual({ id: 7, models: ['mock-chat'] });
          return { status: 400, text: async () => apiKey };
        }
        return accountReceipt(7);
      },
    };
    await expect(registerSiteAccount({ ...options, apiKey: '' })).rejects.toThrow('API key is required');
    expect(calls).toEqual([]);
    await expect(registerSiteAccount({ ...options, apiKey })).rejects.toThrow(/^POST .* returned 400$/);
    expect(calls).toEqual(['/api/sites', '/api/accounts', '/api/trpc/accounts.addModels']);
  });

  it('站点已预置时，只有显式允许才复用平台和地址都相同的站点', async () => {
    const calls: string[] = [];
    let sites = [
      { id: 1, platform: 'openai', url: 'http://127.0.0.1:9' },
      { id: 2, platform: 'gemini', url: 'http://127.0.0.1:9/other' },
      { id: 3, platform: 'gemini', url: 'http://127.0.0.1:9' },
    ].map(row => site(row));
    const options = {
      base: 'http://127.0.0.1:4100', token: 'admin', apiKey: 'synthetic', model: 'mock-chat',
      site: { name: 'live-GEMINI', platform: 'gemini', url: 'http://127.0.0.1:9/' },
      fetchImpl: async (url: string, init: { method: string; body?: string }) => {
        const path = new URL(url).pathname;
        calls.push(`${init.method} ${path}`);
        if (path === '/api/sites') {
          return init.method === 'GET'
            ? { status: 200, text: async () => JSON.stringify(sites) }
            : { status: 409, text: async () => '{"message":"exists","code":"DUPLICATE_SITE","existingSiteId":3}' };
        }
        if (path === '/api/accounts') expect(JSON.parse(init.body!)).toMatchObject({ siteId: 3 });
        if (path === '/api/accounts') return accountReceipt(8);
        return { status: 200, text: async () => JSON.stringify({ result: { data: { id: 8 } } }) };
      },
    };
    await expect(registerSiteAccount({ ...options, reuseExistingSite: true })).resolves.toEqual({ siteId: 3, accountId: 8 });
    expect(calls).toEqual(['POST /api/sites', 'GET /api/sites', 'POST /api/accounts', 'POST /api/trpc/accounts.addModels']);

    await expect(registerSiteAccount({
      ...options, reuseExistingSite: true, site: { ...options.site, url: 'http://127.0.0.1:9/v1beta/' },
    })).resolves.toEqual({ siteId: 3, accountId: 8 });

    calls.length = 0;
    await expect(registerSiteAccount(options)).rejects.toMatchObject({ status: 409 });
    expect(calls).toEqual(['POST /api/sites']);

    sites = sites.slice(0, 2);
    await expect(registerSiteAccount({ ...options, reuseExistingSite: true })).rejects.toMatchObject({ status: 409 });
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

function accountReceipt(accountId: number) {
  return { status: 201, text: async () => JSON.stringify({
    accountId, identityRevision: 1, status: 'active', initialization: { status: 'skipped' },
  }) };
}
