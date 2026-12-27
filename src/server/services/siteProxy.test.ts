import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { withConfig } from '../test-fixtures/withConfig.js';
import { beforeAll, beforeEach, describe, expect, it, onTestFinished, vi } from 'vitest';
import { once } from 'node:events';
import { createServer, type IncomingHttpHeaders } from 'node:http';
import { connect as connectSocket, type AddressInfo } from 'node:net';
import { sql } from 'drizzle-orm';
import { SocksClient } from 'socks';
import { Headers, fetch } from 'undici';

type DbModule = typeof import('../db/index.js');

async function listenLoopback(server: ReturnType<typeof createServer>) {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  onTestFinished(() => server[Symbol.asyncDispose]());
  return 'http://127.0.0.1:' + (server.address() as AddressInfo).port;
}

function startRecordingProxy(origin: string, via: string, tunnels: string[]) {
  const proxy = createServer();
  proxy.on('connect', (request, client, head) => {
    tunnels.push(via + ' ' + request.url);
    const upstream = connectSocket(Number(new URL(origin).port), '127.0.0.1', () => {
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length) upstream.write(head);
      client.pipe(upstream).pipe(client);
    });
    client.on('error', () => upstream.destroy());
    upstream.on('error', () => client.destroy());
  });
  return listenLoopback(proxy);
}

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

  it.each([false, true])('Gemini 保留站点网关鉴权头，按覆盖设置选择 Key，覆盖开关 %s', async (override) => {
    const { withSiteProxyRequestInit, withSiteRecordProxyRequestInit } = await import('./siteProxy.js');
    const site = {
      name: 'gemini', platform: 'gemini', url: 'https://gemini.example.com',
      customHeaders: JSON.stringify({ Authorization: 'Bearer gateway', 'X-Api-Key': 'gateway', 'X-Goog-Api-Key': 'site-key' }),
      customHeadersOverrideRequestHeaders: override,
    };
    await db.insert(schema.sites).values(site).run();
    const options = { headers: { 'x-goog-api-key': 'fixture' } };
    for (const init of [
      await withSiteProxyRequestInit(site.url + '/v1beta/models', options),
      withSiteRecordProxyRequestInit(site, options),
    ]) {
      const headers = new Headers(init.headers);
      expect(headers.get('x-goog-api-key')).toBe(override ? 'site-key' : 'fixture');
      expect(headers.get('authorization')).toBe('Bearer gateway');
      expect(headers.get('x-api-key')).toBe('gateway');
      expect(init.redirect).toBe('error');
    }
  });

  it('只有站点自定义头提供 Gemini Key 时也不向跨源跳转地址发请求', async () => {
    const { withSiteRecordProxyRequestInit } = await import('./siteProxy.js');
    const received = vi.fn((_req, res) => res.end());
    const other = await listenLoopback(createServer(received));
    const origin = await listenLoopback(createServer((_req, res) => res.writeHead(307, { location: other }).end()));
    const init = withSiteRecordProxyRequestInit({ customHeaders: { 'X-Goog-Api-Key': 'site-key' } });
    expect(init.redirect).toBe('error');
    await expect(fetch(origin, init)).rejects.toThrow();
    expect(received).not.toHaveBeenCalled();
  });

  it('Gemini Key 验证和默认端点分发改写路径后保留原站点鉴权', async () => {
    const { isApiKeyRejected } = await import('./apiKeyRejection.js');
    const { executeEndpointFlow } = await import('../proxy-core/orchestration/endpointFlow.js');
    const calls: Array<{ path: string; headers: IncomingHttpHeaders }> = [];
    const origin = await listenLoopback(createServer((req, res) => {
      calls.push({ path: req.url!, headers: req.headers });
      res.end('{}');
    }));
    await db.insert(schema.sites).values({
      name: 'gemini', platform: 'gemini', url: origin + '/v1beta/openai',
      customHeaders: JSON.stringify({ 'x-api-key': 'gateway' }),
    }).run();
    const [site] = await db.select().from(schema.sites).all();
    await isApiKeyRejected(site, 'fixture', site.url);
    const path = '/v1beta/models/test:generateContent';
    const result = await executeEndpointFlow({
      siteUrl: site.url, endpointCandidates: ['chat'],
      buildRequest: (endpoint) => ({ endpoint, path, headers: { 'x-goog-api-key': 'fixture' }, body: {} }),
    });
    expect(result.ok).toBe(true);
    if (result.ok) await result.upstream.text();
    expect(calls.map((call) => call.path)).toEqual(['/v1beta/models', path]);
    for (const { headers } of calls) {
      expect(headers).toMatchObject({ 'x-goog-api-key': 'fixture', 'x-api-key': 'gateway' });
      expect(headers.authorization).toBeUndefined();
    }
  });

  it.each([
    { status: 200, via: 'site', override: false },
    { status: 503, via: 'site', override: true },
    { status: 200, via: 'system', override: false },
    { status: 503, via: 'account', override: false },
  ])('Gemini 兼容接口返回 $status 后，原生列表每页沿用原站点的头和 $via 代理', async ({ status, via, override }) => {
    const { GeminiAdapter } = await import('./platforms/gemini.js');
    const { withAccountProxyOverride } = await import('./siteProxy.js');
    const tunnels: string[] = [];
    const calls: Array<{ path: string; headers: IncomingHttpHeaders }> = [];
    const origin = await listenLoopback(createServer((req, res) => {
      calls.push({ path: req.url!, headers: req.headers });
      // 每次请求新建隧道，逐页核对代理。
      res.setHeader('connection', 'close');
      if (req.url === '/v1beta/openai/models') return res.writeHead(status).end('{"data":[]}');
      res.end(JSON.stringify(req.url?.includes('pageToken')
        ? { models: [{ name: 'models/second' }] }
        : { models: [{ name: 'models/first' }], nextPageToken: 'next' }));
    }));
    const siteUrl = origin + '/v1beta/openai';
    const proxy = await startRecordingProxy(origin, via === 'system' ? 'system' : 'site', tunnels);
    const account = via === 'account' ? await startRecordingProxy(origin, 'account', tunnels) : null;
    if (via === 'system') withConfig({ systemProxyUrl: proxy });
    await db.insert(schema.sites).values([{
      name: 'configured', platform: 'gemini', url: siteUrl,
      proxyUrl: via === 'system' ? null : proxy, useSystemProxy: via === 'system',
      customHeaders: JSON.stringify({ 'x-site': 'configured', 'x-goog-api-key': 'site-key' }),
      customHeadersOverrideRequestHeaders: override,
    }, {
      name: 'other', platform: 'gemini', url: origin + '/v1beta', customHeaders: '{"x-site":"other"}',
    }]).run();
    const site = (await db.select().from(schema.sites).all()).find((row) => row.url === siteUrl)!;
    const models = await withAccountProxyOverride(account, () =>
      new GeminiAdapter().getModels(siteUrl, 'fixture', undefined, undefined, site));
    expect(models).toEqual(['first', 'second']);
    expect(calls.map(({ path }) => path)).toEqual(['/v1beta/openai/models', '/v1beta/models', '/v1beta/models?pageToken=next']);
    expect(tunnels).toEqual(Array(3).fill(via + ' ' + new URL(origin).host));
    for (const { headers } of calls.slice(1)) {
      expect(headers['x-site']).toBe('configured');
      expect(headers['x-goog-api-key']).toBe(override ? 'site-key' : 'fixture');
      expect(headers.authorization).toBeUndefined();
      expect(headers['x-api-key']).toBeUndefined();
    }
  });

  it('Gemini 从原生列表回退到兼容接口时不借用同域兼容站点的凭据', async () => {
    const { GeminiAdapter } = await import('./platforms/gemini.js');
    const calls: Array<[string, string | undefined, string | undefined]> = [];
    const origin = await listenLoopback(createServer((req, res) => {
      calls.push([req.url!, req.headers.authorization, req.headers['x-goog-api-key'] as string | undefined]);
      res.end(req.url === '/v1beta/models' ? '{"models":[]}' : '{"data":[{"id":"test"}]}');
    }));
    const url = origin + '/v1beta';
    await db.insert(schema.sites).values([
      { name: 'native', platform: 'gemini', url },
      { name: 'other', platform: 'gemini', url: url + '/openai',
        customHeaders: '{"authorization":"Bearer other"}', customHeadersOverrideRequestHeaders: true },
    ]).run();
    const site = (await db.select().from(schema.sites).all()).find((row) => row.url === url)!;
    expect(await new GeminiAdapter().getModels(url, 'fixture', undefined, undefined, site)).toEqual(['test']);
    expect(calls).toEqual([
      ['/v1beta/models', undefined, 'fixture'],
      ['/v1beta/openai/models', 'Bearer fixture', undefined],
    ]);
  });

  it.each(['gemini', 'openai'])('同网址先插入 %s 时，Gemini 备用地址和自动验证都只用所选站点的代理和请求头', async (first) => {
    const { GeminiAdapter } = await import('./platforms/gemini.js');
    const { getModelsWithSiteApiEndpointPool } = await import('./manualAccountCreationService.js');
    const { prepareAccountTokenVerification } = await import('./accountTokenVerification.js');
    const tunnels: string[] = [];
    const calls: Array<[string, string | string[] | undefined]> = [];
    const origin = await listenLoopback(createServer((req, res) => {
      calls.push([req.url!, req.headers['x-api-key']]);
      res.setHeader('connection', 'close');
      res.end(req.url === '/v1beta/openai/models' ? '{"data":[]}' : '{"models":[{"name":"models/test"}]}');
    }));
    const rows = [];
    for (const platform of [first, first === 'gemini' ? 'openai' : 'gemini']) {
      rows.push({
        name: platform, platform, url: origin + '/console',
        proxyUrl: await startRecordingProxy(origin, platform, tunnels),
        customHeaders: JSON.stringify({ 'x-api-key': platform + '-gateway' }),
      });
    }
    await db.insert(schema.sites).values(rows).run();
    const site = (await db.select().from(schema.sites).all()).find((row) => row.platform === 'gemini')!;
    await db.insert(schema.siteApiEndpoints).values({ siteId: site.id, url: origin + '/v1beta/openai' }).run();
    const adapter = new GeminiAdapter();
    expect(await getModelsWithSiteApiEndpointPool(site, adapter, 'fixture')).toEqual(['test']);
    expect(await prepareAccountTokenVerification(site, adapter, 'fixture').verifyPreview()).toMatchObject({ models: ['test'] });
    expect(calls).toEqual([
      ['/v1beta/openai/models', 'gemini-gateway'], ['/v1beta/models', 'gemini-gateway'],
      ['/console/v1beta/models', 'gemini-gateway'],
    ]);
    expect(tunnels).toEqual(Array(3).fill('gemini ' + new URL(origin).host));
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
