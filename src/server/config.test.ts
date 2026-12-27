import Fastify from 'fastify';
import { describe, expect, it } from 'vitest';
import { buildConfig, buildFastifyOptions } from './config.js';

describe('buildConfig', () => {
  it('协议选路缺省和非法环境值都保留原选路方式', () => {
    expect(buildConfig({}).protocolRoutingMode).toBe('default');
    expect(buildConfig({ PROTOCOL_ROUTING_MODE: 'invalid' }).protocolRoutingMode).toBe('default');
    expect(buildConfig({ PROTOCOL_ROUTING_MODE: ' Prefer ' }).protocolRoutingMode).toBe('prefer');
    expect(buildConfig({ PROTOCOL_ROUTING_MODE: 'strict' }).protocolRoutingMode).toBe('strict');
  });

  it('defaults to external listen host for server deployments', () => {
    const config = buildConfig({});

    expect(config.listenHost).toBe('0.0.0.0');
    expect(config.port).toBe(4000);
    expect(config.dataDir).toBe('./data');
  });

  it('aligns desktop deployments with server deployments for listen host', () => {
    const config = buildConfig({
      HOST: '0.0.0.0',
      METAPI_DESKTOP: '1',
      PORT: '4312',
      DATA_DIR: '/tmp/metapi-data',
    });

    expect(config.listenHost).toBe('0.0.0.0');
    expect(config.port).toBe(4312);
    expect(config.dataDir).toBe('/tmp/metapi-data');
  });

  it('honors explicit loopback host outside desktop mode', () => {
    const config = buildConfig({
      HOST: '127.0.0.1',
    });

    expect(config.listenHost).toBe('127.0.0.1');
  });

  it('defaults telegram api base url to the official endpoint', () => {
    const config = buildConfig({});

    expect(config.telegramApiBaseUrl).toBe('https://api.telegram.org');
    expect(config.telegramMessageThreadId).toBe('');
  });

  it('accepts telegram message thread id from environment', () => {
    const config = buildConfig({
      TELEGRAM_MESSAGE_THREAD_ID: '77',
    });

    expect(config.telegramMessageThreadId).toBe('77');
  });

  it('ships CLI-aligned OAuth defaults', () => {
    const config = buildConfig({});

    expect(config.codexClientId).toBe('app_EMoamEEZ73f0CkXaXp7hrann');
    expect(config.codexResponsesWebsocketBeta).toBe('responses_websockets=2026-02-06');
    expect(config.claudeClientId).toBe('9d1c250a-e61b-44d9-88ed-5944d1962f5e');
    expect(config.claudeClientSecret).toBe('');
  });

  it('allows overriding the codex websocket beta gate from environment', () => {
    const config = buildConfig({
      CODEX_RESPONSES_WEBSOCKET_BETA: 'responses_websockets=2099-01-01',
    });

    expect(config.codexResponsesWebsocketBeta).toBe('responses_websockets=2099-01-01');
  });

  it('访问日志只记录路径，查询凭据仍能交给路由', async () => {
    const options = buildFastifyOptions(buildConfig({}));
    const lines: string[] = [];
    const app = Fastify({
      ...options,
      logger: {
        ...(typeof options.logger === 'object' ? options.logger : {}),
        stream: { write: (line) => { lines.push(line); } },
      },
    });
    try {
      app.get('/models', async (request) => request.query);
      app.get('/duplicate', (_request, reply) => {
        reply.send('first');
        reply.send('second');
      });
      const response = await app.inject('/models?k%65y=private-key&fields=a');
      expect(response.json()).toEqual({ key: 'private-key', fields: 'a' });
      await app.inject('/missing?key=other-key');
      await app.inject('/duplicate?key=third-key');
      expect(lines.join('')).toContain('"url":"/models"');
      expect(lines.join('')).not.toMatch(/private-key|other-key|third-key/);
    } finally {
      await app.close();
    }
  });

  it('accepts JSON request bodies larger than Fastify default 1 MiB', async () => {
    const app = Fastify(buildFastifyOptions(buildConfig({})));
    const largeText = 'a'.repeat(2 * 1024 * 1024);

    app.post('/echo', async (request) => {
      const body = request.body as { text?: string };
      return { textLength: body.text?.length ?? 0 };
    });

    const response = await app.inject({
      method: 'POST',
      url: '/echo',
      payload: { text: largeText },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({ textLength: largeText.length });
    await app.close();
  });

  it('does not trust forwarded client IP headers by default', async () => {
    const app = Fastify(buildFastifyOptions(buildConfig({})));

    app.get('/ip', async (request) => ({
      ip: request.ip,
    }));

    const response = await app.inject({
      method: 'GET',
      url: '/ip',
      remoteAddress: '10.0.0.8',
      headers: {
        'x-forwarded-for': '203.0.113.5, 10.0.0.8',
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toEqual({ ip: '10.0.0.8' });
    await app.close();
  });

  it('trusts forwarded client IP headers only from configured TRUSTED_PROXIES', async () => {
    const app = Fastify(buildFastifyOptions(buildConfig({ TRUSTED_PROXIES: '10.0.0.0/8' })));

    app.get('/ip', async (request) => ({
      ip: request.ip,
    }));

    const trusted = await app.inject({
      method: 'GET',
      url: '/ip',
      remoteAddress: '10.0.0.8',
      headers: { 'x-forwarded-for': '203.0.113.5, 10.0.0.8' },
    });
    expect(trusted.json()).toEqual({ ip: '203.0.113.5' });

    const untrusted = await app.inject({
      method: 'GET',
      url: '/ip',
      remoteAddress: '198.51.100.20',
      headers: { 'x-forwarded-for': '203.0.113.5' },
    });
    expect(untrusted.json()).toEqual({ ip: '198.51.100.20' });
    await app.close();
  });
});
