import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { connect as connectSocket } from 'node:net';
import { sql } from 'drizzle-orm';
import { SocksClient } from 'socks';
import { Headers, fetch } from 'undici';

type DbModule = typeof import('../db/index.js');

describe('siteProxy', () => {
  let db: DbModule['db'];
  let schema: DbModule['schema'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
  });

  beforeEach(async () => {
    const { invalidateSiteProxyCache } = await import('./siteProxy.js');
    await db.delete(schema.accounts).run();
    await db.delete(schema.settings).run();
    await db.delete(schema.sites).run();
    invalidateSiteProxyCache();
  });

  it('resolves system proxy only for sites that opt in', async () => {
    await db.insert(schema.settings).values({
      key: 'system_proxy_url',
      value: JSON.stringify('http://127.0.0.1:7890'),
    }).run();

    await db.run(sql`
      INSERT INTO sites (name, url, platform, use_system_proxy)
      VALUES
        ('base-site', 'https://relay.example.com', 'new-api', 0),
        ('openai-site', 'https://relay.example.com/openai', 'new-api', 1)
    `);

    const { resolveSiteProxyUrlByRequestUrl } = await import('./siteProxy.js');
    expect(await resolveSiteProxyUrlByRequestUrl('https://relay.example.com/openai/v1/models'))
      .toBe('http://127.0.0.1:7890');
    expect(await resolveSiteProxyUrlByRequestUrl('https://relay.example.com/v1/models'))
      .toBeNull();
  });

  it('prefers site-specific proxy url over the shared system proxy', async () => {
    await db.insert(schema.settings).values({
      key: 'system_proxy_url',
      value: JSON.stringify('http://127.0.0.1:7890'),
    }).run();

    await db.run(sql`
      INSERT INTO sites (name, url, platform, proxy_url, use_system_proxy)
      VALUES ('proxy-site', 'https://proxy-site.example.com', 'new-api', 'socks5://127.0.0.1:1080', 1)
    `);

    const { resolveSiteProxyUrlByRequestUrl } = await import('./siteProxy.js');
    expect(await resolveSiteProxyUrlByRequestUrl('https://proxy-site.example.com/v1/models'))
      .toBe('socks5://127.0.0.1:1080');
  });

  it('injects dispatcher when a site opts into the configured system proxy', async () => {
    await db.insert(schema.settings).values({
      key: 'system_proxy_url',
      value: JSON.stringify('http://127.0.0.1:7890'),
    }).run();
    await db.run(sql`
      INSERT INTO sites (name, url, platform, use_system_proxy)
      VALUES ('proxy-site', 'https://proxy-site.example.com', 'new-api', 1)
    `);

    const { withSiteProxyRequestInit } = await import('./siteProxy.js');
    const requestInit = await withSiteProxyRequestInit('https://proxy-site.example.com/v1/chat/completions', {
      method: 'POST',
    });

    expect('dispatcher' in requestInit).toBe(true);
  });

  it('injects dispatcher when a site defines its own proxy url', async () => {
    await db.run(sql`
      INSERT INTO sites (name, url, platform, proxy_url, use_system_proxy)
      VALUES ('proxy-site', 'https://proxy-site.example.com', 'new-api', 'http://127.0.0.1:7890', 0)
    `);

    const { withSiteProxyRequestInit } = await import('./siteProxy.js');
    const requestInit = await withSiteProxyRequestInit('https://proxy-site.example.com/v1/chat/completions', {
      method: 'POST',
    });

    expect('dispatcher' in requestInit).toBe(true);
  });

  it('injects a working dispatcher for socks5 system proxies', async () => {
    const upstreamServer = createServer((_request, response) => {
      response.writeHead(200, { 'content-type': 'application/json' });
      response.end(JSON.stringify({ ok: true }));
    });
    upstreamServer.listen(0, '127.0.0.1');
    await once(upstreamServer, 'listening');
    const upstreamAddress = upstreamServer.address();
    if (!upstreamAddress || typeof upstreamAddress === 'string') {
      throw new Error('Failed to determine upstream server address');
    }
    const requestUrl = `http://proxy-site.example.com:${upstreamAddress.port}/v1/chat/completions`;

    await db.insert(schema.settings).values({
      key: 'system_proxy_url',
      value: JSON.stringify('socks5h://127.0.0.1:1080'),
    }).run();
    await db.run(sql`
      INSERT INTO sites (name, url, platform, use_system_proxy)
      VALUES ('proxy-site', ${`http://proxy-site.example.com:${upstreamAddress.port}`}, 'new-api', 1)
    `);

    const createConnectionSpy = vi.spyOn(SocksClient, 'createConnection').mockImplementation(async () => {
      const socket = connectSocket(upstreamAddress.port, '127.0.0.1');
      await once(socket, 'connect');
      return { socket } as Awaited<ReturnType<typeof SocksClient.createConnection>>;
    });

    try {
      const { withSiteProxyRequestInit } = await import('./siteProxy.js');
      const requestInit = await withSiteProxyRequestInit(requestUrl, {
        method: 'GET',
      });

      expect('dispatcher' in requestInit).toBe(true);

      const response = await fetch(requestUrl, requestInit);

      expect(response.status).toBe(200);
      expect(createConnectionSpy).toHaveBeenCalledTimes(1);
      expect(createConnectionSpy).toHaveBeenCalledWith(expect.objectContaining({
        command: 'connect',
        proxy: expect.objectContaining({
          host: '127.0.0.1',
          port: 1080,
          type: 5,
        }),
        destination: expect.objectContaining({
          host: 'proxy-site.example.com',
          port: upstreamAddress.port,
        }),
      }));
    } finally {
      createConnectionSpy.mockRestore();
      await new Promise<void>((resolve, reject) => {
        upstreamServer.close((error) => {
          if (error) {
            reject(error);
            return;
          }
          resolve();
        });
      });
    }
  });

  it('merges site custom headers by matched request url and keeps explicit headers authoritative', async () => {
    await db.insert(schema.sites).values({
      name: 'headers-site',
      url: 'https://headers-site.example.com',
      platform: 'new-api',
      customHeaders: JSON.stringify({
        'cf-access-client-id': 'site-client',
        authorization: 'Bearer site-default',
      }),
    }).run();

    const { withSiteProxyRequestInit } = await import('./siteProxy.js');
    const requestInit = await withSiteProxyRequestInit('https://headers-site.example.com/v1/models', {
      method: 'GET',
      headers: {
        Authorization: 'Bearer request-token',
        'X-Trace-Id': 'trace-1',
      },
    });
    const headers = new Headers(requestInit.headers);

    expect(headers.get('cf-access-client-id')).toBe('site-client');
    expect(headers.get('authorization')).toBe('Bearer request-token');
    expect(headers.get('x-trace-id')).toBe('trace-1');
  });

  it('lets matched site custom headers override explicit headers when configured', async () => {
    await db.insert(schema.sites).values({
      name: 'headers-override-site',
      url: 'https://headers-override-site.example.com',
      platform: 'new-api',
      customHeaders: JSON.stringify({
        Authorization: 'Bearer site-token',
        'User-Agent': 'site-agent',
      }),
      customHeadersOverrideRequestHeaders: true,
    }).run();

    const { withSiteProxyRequestInit } = await import('./siteProxy.js');
    const requestInit = await withSiteProxyRequestInit('https://headers-override-site.example.com/v1/models', {
      method: 'GET',
      headers: {
        authorization: 'Bearer request-token',
        'user-agent': 'request-agent',
        'X-Trace-Id': 'trace-1',
      },
    });
    const headers = new Headers(requestInit.headers);

    expect(headers.get('authorization')).toBe('Bearer site-token');
    expect(headers.get('user-agent')).toBe('site-agent');
    expect(headers.get('x-trace-id')).toBe('trace-1');
  });

  it('Gemini 原生请求合并站点自定义头后仍只用一种鉴权，且不跟随跳转', async () => {
    const { withSiteProxyRequestInit, withSiteRecordProxyRequestInit } = await import('./siteProxy.js');
    const site = {
      name: 'gemini', platform: 'gemini', url: 'https://gemini.example.com',
      customHeaders: JSON.stringify({ authorization: 'Bearer site-token', 'x-site': 'keep' }),
    };
    await db.insert(schema.sites).values(site).run();
    const options = { headers: { 'x-goog-api-key': 'fixture' } };
    for (const init of [
      await withSiteProxyRequestInit(site.url + '/v1beta/models', options),
      withSiteRecordProxyRequestInit(site, options),
    ]) {
      const headers = new Headers(init.headers);
      expect(headers.get('x-goog-api-key')).toBe('fixture');
      expect(headers.get('x-site')).toBe('keep');
      expect(headers.has('authorization')).toBe(false);
      expect(init.redirect).toBe('error');
    }
  });

  it('merges site custom headers from site records even without cache lookup', async () => {
    const { withSiteRecordProxyRequestInit } = await import('./siteProxy.js');
    const requestInit = withSiteRecordProxyRequestInit({
      proxyUrl: 'http://127.0.0.1:7890',
      useSystemProxy: false,
      customHeaders: JSON.stringify({
        'x-site-scope': 'site-level',
      }),
    }, {
      method: 'POST',
      headers: {
        'X-Request-Id': 'req-1',
      },
    });
    const headers = new Headers(requestInit.headers);

    expect(headers.get('x-site-scope')).toBe('site-level');
    expect(headers.get('x-request-id')).toBe('req-1');
    expect('dispatcher' in requestInit).toBe(true);
  });

  it('lets direct site record custom headers override explicit headers when configured', async () => {
    const { withSiteRecordProxyRequestInit } = await import('./siteProxy.js');
    const requestInit = withSiteRecordProxyRequestInit({
      proxyUrl: null,
      useSystemProxy: false,
      customHeaders: JSON.stringify({
        Authorization: 'Bearer site-token',
        'User-Agent': 'site-agent',
      }),
      customHeadersOverrideRequestHeaders: true,
    }, {
      method: 'POST',
      headers: {
        authorization: 'Bearer request-token',
        'user-agent': 'request-agent',
      },
    });
    const headers = new Headers(requestInit.headers);

    expect(headers.get('authorization')).toBe('Bearer site-token');
    expect(headers.get('user-agent')).toBe('site-agent');
  });

  it('merges parsed-object site custom headers from site records', async () => {
    const { withSiteRecordProxyRequestInit } = await import('./siteProxy.js');
    const requestInit = withSiteRecordProxyRequestInit({
      proxyUrl: 'http://127.0.0.1:7890',
      useSystemProxy: false,
      customHeaders: {
        'x-site-scope': 'site-level',
      },
    }, {
      method: 'POST',
      headers: {
        'X-Request-Id': 'req-1',
      },
    });
    const headers = new Headers(requestInit.headers);

    expect(headers.get('x-site-scope')).toBe('site-level');
    expect(headers.get('x-request-id')).toBe('req-1');
  });

  it('resolveChannelProxyUrl prefers account proxy over site proxy', async () => {
    const { resolveChannelProxyUrl } = await import('./siteProxy.js');

    const accountConfig = JSON.stringify({ proxyUrl: 'http://account-proxy:8080' });
    const siteWithProxy = { useSystemProxy: true };

    expect(resolveChannelProxyUrl(siteWithProxy, accountConfig)).toBe('http://account-proxy:8080');
    expect(resolveChannelProxyUrl(siteWithProxy, null)).toBeNull();
    expect(resolveChannelProxyUrl(siteWithProxy, JSON.stringify({}))).toBeNull();
  });

  it('withSiteRecordProxyRequestInit uses account proxy when provided', async () => {
    const { withSiteRecordProxyRequestInit } = await import('./siteProxy.js');
    const result = withSiteRecordProxyRequestInit(
      { useSystemProxy: false },
      { method: 'POST' },
      'http://account-proxy:8080',
    );
    expect('dispatcher' in result).toBe(true);
  });

  it('withSiteRecordProxyRequestInit ignores invalid account proxy', async () => {
    const { withSiteRecordProxyRequestInit } = await import('./siteProxy.js');
    const result = withSiteRecordProxyRequestInit(
      { useSystemProxy: false },
      { method: 'POST' },
      'not-a-url',
    );
    expect('dispatcher' in result).toBe(false);
  });

  it('withAccountProxyOverride sets ALS context for nested proxy calls', async () => {
    const { withAccountProxyOverride, withSiteProxyRequestInit } = await import('./siteProxy.js');

    await db.insert(schema.sites).values({
      name: 'als-site',
      url: 'https://als-site.example.com',
      platform: 'new-api',
    }).run();

    const result = await withAccountProxyOverride(
      'http://account-als-proxy:9090',
      async () => {
        return withSiteProxyRequestInit('https://als-site.example.com/v1/models', {
          method: 'GET',
        });
      },
    );

    expect('dispatcher' in result).toBe(true);
  });

  it('withAccountProxyOverride skips ALS when proxy is null', async () => {
    const { withAccountProxyOverride, withSiteProxyRequestInit } = await import('./siteProxy.js');

    await db.insert(schema.sites).values({
      name: 'als-null-site',
      url: 'https://als-null-site.example.com',
      platform: 'new-api',
    }).run();

    const result = await withAccountProxyOverride(
      null,
      async () => {
        return withSiteProxyRequestInit('https://als-null-site.example.com/v1/models', {
          method: 'GET',
        });
      },
    );

    expect('dispatcher' in result).toBe(false);
  });
});
