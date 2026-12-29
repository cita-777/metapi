import { createRouteApp, migrateTestDb } from '../test-fixtures/tempDb.js';
import { withConfig } from '../test-fixtures/withConfig.js';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { eq } from 'drizzle-orm';
import { resetRequestRateLimitStore } from '../middleware/requestRateLimit.js';

type DbModule = typeof import('../db/index.js');
type ConfigModule = typeof import('../config.js');

describe('settings and auth events', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];
  let config: ConfigModule['config'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const configModule = await import('../config.js');
    const { registerAdminRpc } = await import('./index.js');

    config = configModule.config;

    app = await createRouteApp(registerAdminRpc);
  });

  beforeEach(async () => {
    resetRequestRateLimitStore();
    await db.delete(schema.events).run();
    await db.delete(schema.settings).run();

    withConfig({
      authToken: 'old-admin-token-123',
      proxyToken: 'sk-old-proxy-token-123',
      systemProxyUrl: '',
      checkinCron: '0 8 * * *',
      checkinScheduleMode: 'cron',
      checkinIntervalHours: 6,
      balanceRefreshCron: '0 * * * *',
      logCleanupConfigured: false,
      logCleanupCron: '0 6 * * *',
      logCleanupUsageLogsEnabled: false,
      logCleanupProgramLogsEnabled: false,
      logCleanupRetentionDays: 30,
      codexUpstreamWebsocketEnabled: false,
      proxySessionChannelConcurrencyLimit: 2,
      proxySessionChannelQueueWaitMs: 1500,
      proxyDebugTraceEnabled: false,
      proxyDebugCaptureHeaders: true,
      proxyDebugCaptureBodies: false,
      proxyDebugCaptureStreamChunks: false,
      proxyDebugTargetSessionId: '',
      proxyDebugTargetClientKind: '',
      proxyDebugTargetModel: '',
      proxyDebugRetentionHours: 24,
      proxyDebugMaxBodyBytes: 262144,
      routingFallbackUnitCost: 1,
      proxyFirstByteTimeoutSec: 0,
      tokenRouterFailureCooldownMaxSec: 30 * 24 * 60 * 60,
      disableCrossProtocolFallback: false,
      payloadRules: {
        default: [],
        defaultRaw: [],
        override: [],
        overrideRaw: [],
        filter: [],
      },
      telegramEnabled: false,
      telegramApiBaseUrl: 'https://api.telegram.org',
      telegramBotToken: '',
      telegramChatId: '',
      telegramUseSystemProxy: false,
      telegramMessageThreadId: '',
      globalBlockedBrands: [],
      globalAllowedModels: [],
    });
  });

  const read = async () => (await app.inject('/api/trpc/settings.read')).json().result.data;

  it('局部保存保留旧值，只按明确要求清除秘密项', async () => {
    const save = (payload: object) => app.inject({ method: 'POST', url: '/api/trpc/settings.save', payload });
    withConfig({ smtpPass: '' });
    const first = await save({ smtpPass: 'fixture-password', proxyFirstByteTimeoutSec: 18 });
    expect(first.statusCode).toBe(200);
    expect(first.body).not.toContain('fixture-password');
    const masked = (await read()).smtpPassMasked;
    expect(masked).toContain('****');
    expect((await save({ smtpPass: '', workspaceName: 'Shared workspace' })).json().result.data.persistedFields)
      .toEqual(['workspaceName']);
    expect(await read()).toMatchObject({ smtpPassMasked: masked, workspaceName: 'Shared workspace', proxyFirstByteTimeoutSec: 18 });
    expect((await save({ clearSecrets: ['smtpPass'] })).statusCode).toBe(200);
    expect((await read()).smtpPassMasked).toBe('');
    expect(config.smtpPass).toBe('');
  });

  it('appends event when runtime settings are updated', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      payload: {
        proxyToken: 'sk-new-proxy-token-456',
        checkinCron: '5 9 * * *',
      },
    });

    expect(response.statusCode).toBe(200);

    const events = await db.select().from(schema.events).all();
    expect(events.length).toBe(1);
    expect(events[0]).toMatchObject({
      type: 'status',
      title: '运行时设置已更新',
      relatedType: 'settings',
    });
    expect(events[0].message || '').toContain('代理访问 Token');
    expect(events[0].message || '').toContain('签到 Cron');
  });

  it('persists and returns checkin interval mode from runtime settings', async () => {
    const updateResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      payload: {
        checkinScheduleMode: 'interval',
        checkinIntervalHours: 8,
        checkinCron: '0 8 * * *',
      },
    });

    expect(updateResponse.statusCode).toBe(200);
    const updated = await read() as { checkinScheduleMode?: string; checkinIntervalHours?: number };
    expect(updated.checkinScheduleMode).toBe('interval');
    expect(updated.checkinIntervalHours).toBe(8);

    const savedMode = await db.select().from(schema.settings).where(eq(schema.settings.key, 'checkin_schedule_mode')).get();
    const savedInterval = await db.select().from(schema.settings).where(eq(schema.settings.key, 'checkin_interval_hours')).get();
    expect(savedMode?.value).toBe(JSON.stringify('interval'));
    expect(savedInterval?.value).toBe(JSON.stringify(8));
  });

  it('persists codex upstream websocket and session lease settings from runtime settings', async () => {
    const updateResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      payload: {
        codexUpstreamWebsocketEnabled: true,
        proxySessionChannelConcurrencyLimit: 6,
        proxySessionChannelQueueWaitMs: 4200,
      },
    });

    expect(updateResponse.statusCode).toBe(200);
    const updated = await read() as {
      codexUpstreamWebsocketEnabled?: boolean;
      proxySessionChannelConcurrencyLimit?: number;
      proxySessionChannelQueueWaitMs?: number;
    };
    expect(updated.codexUpstreamWebsocketEnabled).toBe(true);
    expect(updated.proxySessionChannelConcurrencyLimit).toBe(6);
    expect(updated.proxySessionChannelQueueWaitMs).toBe(4200);
    expect(config.codexUpstreamWebsocketEnabled).toBe(true);
    expect(config.proxySessionChannelConcurrencyLimit).toBe(6);
    expect(config.proxySessionChannelQueueWaitMs).toBe(4200);

    const savedWebsocket = await db.select().from(schema.settings).where(eq(schema.settings.key, 'codex_upstream_websocket_enabled')).get();
    const savedConcurrency = await db.select().from(schema.settings).where(eq(schema.settings.key, 'proxy_session_channel_concurrency_limit')).get();
    const savedQueueWait = await db.select().from(schema.settings).where(eq(schema.settings.key, 'proxy_session_channel_queue_wait_ms')).get();
    expect(savedWebsocket?.value).toBe(JSON.stringify(true));
    expect(savedConcurrency?.value).toBe(JSON.stringify(6));
    expect(savedQueueWait?.value).toBe(JSON.stringify(4200));
  });

  it('persists proxy debug runtime settings from runtime settings', async () => {
    const updateResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      payload: {
        proxyDebugTraceEnabled: true,
        proxyDebugCaptureHeaders: true,
        proxyDebugCaptureBodies: true,
        proxyDebugCaptureStreamChunks: true,
        proxyDebugTargetSessionId: 'sess-debug-1',
        proxyDebugTargetClientKind: 'codex',
        proxyDebugTargetModel: 'gpt-4o',
        proxyDebugRetentionHours: 12,
        proxyDebugMaxBodyBytes: 131072,
      },
    });

    expect(updateResponse.statusCode).toBe(200);
    const updated = await read() as {
      proxyDebugTraceEnabled?: boolean;
      proxyDebugCaptureHeaders?: boolean;
      proxyDebugCaptureBodies?: boolean;
      proxyDebugCaptureStreamChunks?: boolean;
      proxyDebugTargetSessionId?: string;
      proxyDebugTargetClientKind?: string;
      proxyDebugTargetModel?: string;
      proxyDebugRetentionHours?: number;
      proxyDebugMaxBodyBytes?: number;
    };
    expect(updated).toMatchObject({
      proxyDebugTraceEnabled: true,
      proxyDebugCaptureHeaders: true,
      proxyDebugCaptureBodies: true,
      proxyDebugCaptureStreamChunks: true,
      proxyDebugTargetSessionId: 'sess-debug-1',
      proxyDebugTargetClientKind: 'codex',
      proxyDebugTargetModel: 'gpt-4o',
      proxyDebugRetentionHours: 12,
      proxyDebugMaxBodyBytes: 131072,
    });

    const savedEnabled = await db.select().from(schema.settings).where(eq(schema.settings.key, 'proxy_debug_trace_enabled')).get();
    const savedHeaders = await db.select().from(schema.settings).where(eq(schema.settings.key, 'proxy_debug_capture_headers')).get();
    const savedBodies = await db.select().from(schema.settings).where(eq(schema.settings.key, 'proxy_debug_capture_bodies')).get();
    const savedStreamChunks = await db.select().from(schema.settings).where(eq(schema.settings.key, 'proxy_debug_capture_stream_chunks')).get();
    const savedTargetSessionId = await db.select().from(schema.settings).where(eq(schema.settings.key, 'proxy_debug_target_session_id')).get();
    const savedTargetClientKind = await db.select().from(schema.settings).where(eq(schema.settings.key, 'proxy_debug_target_client_kind')).get();
    const savedTargetModel = await db.select().from(schema.settings).where(eq(schema.settings.key, 'proxy_debug_target_model')).get();
    const savedRetentionHours = await db.select().from(schema.settings).where(eq(schema.settings.key, 'proxy_debug_retention_hours')).get();
    const savedMaxBodyBytes = await db.select().from(schema.settings).where(eq(schema.settings.key, 'proxy_debug_max_body_bytes')).get();
    expect(savedEnabled?.value).toBe(JSON.stringify(true));
    expect(savedHeaders?.value).toBe(JSON.stringify(true));
    expect(savedBodies?.value).toBe(JSON.stringify(true));
    expect(savedStreamChunks?.value).toBe(JSON.stringify(true));
    expect(savedTargetSessionId?.value).toBe(JSON.stringify('sess-debug-1'));
    expect(savedTargetClientKind?.value).toBe(JSON.stringify('codex'));
    expect(savedTargetModel?.value).toBe(JSON.stringify('gpt-4o'));
    expect(savedRetentionHours?.value).toBe(JSON.stringify(12));
    expect(savedMaxBodyBytes?.value).toBe(JSON.stringify(131072));
  });

  it('persists payload rules and returns the normalized runtime value', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      payload: {
        payloadRules: {
          override: [
            {
              models: [{ name: 'gpt-*', protocol: 'codex' }],
              params: {
                'reasoning.effort': 'high',
              },
            },
          ],
          'override-raw': [
            {
              models: [{ name: 'gpt-*', protocol: 'codex' }],
              params: {
                response_format: '{"type":"json_schema"}',
              },
            },
          ],
        },
      },
    });

    expect(response.statusCode).toBe(200);
    const payload = await read() as {
      payloadRules?: {
        default?: unknown[];
        defaultRaw?: unknown[];
        override?: Array<{ params?: Record<string, unknown> }>;
        overrideRaw?: Array<{ params?: Record<string, unknown> }>;
        filter?: unknown[];
      };
    };
    expect(payload.payloadRules).toEqual({
      default: [],
      defaultRaw: [],
      override: [
        {
          models: [{ name: 'gpt-*', protocol: 'codex' }],
          params: {
            'reasoning.effort': 'high',
          },
        },
      ],
      overrideRaw: [
        {
          models: [{ name: 'gpt-*', protocol: 'codex' }],
          params: {
            response_format: '{"type":"json_schema"}',
          },
        },
      ],
      filter: [],
    });

    const saved = await db.select().from(schema.settings).where(eq(schema.settings.key, 'payload_rules')).get();
    expect(saved).toBeTruthy();
    expect(JSON.parse(String(saved?.value))).toEqual(payload.payloadRules);
    expect(config.payloadRules).toEqual(payload.payloadRules);

    const events = await db.select().from(schema.events).all();
    expect(events.some((event) => (event.message || '').includes('Payload 规则'))).toBe(true);
  });

  it('rejects invalid payload raw rules with a clear message', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      payload: {
        payloadRules: {
          'override-raw': [
            {
              models: [{ name: 'gpt-*', protocol: 'codex' }],
              params: {
                response_format: '{broken-json',
              },
            },
          ],
        },
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().error.data.reason).toBe('INVALID_INPUT');

    const saved = await db.select().from(schema.settings).where(eq(schema.settings.key, 'payload_rules')).get();
    expect(saved).toBeFalsy();
  });

  it('ignores forwarded headers from untrusted peers when reporting admin IP', async () => {
    withConfig({ trustedProxies: [] });
    const response = await app.inject({
      method: 'GET',
      url: '/api/trpc/settings.read',
      remoteAddress: '10.0.0.8',
      headers: {
        'x-forwarded-for': '203.0.113.5, 10.0.0.8',
      },
    });

    expect(response.statusCode).toBe(200);
    const body = response.json().result.data as { currentAdminIp?: string; serverTimeZone?: string };
    expect(body.currentAdminIp).toBe('10.0.0.8');
    expect(typeof body.serverTimeZone).toBe('string');
    expect((body.serverTimeZone || '').length).toBeGreaterThan(0);
  });

  it('returns forwarded admin IP when the peer is a configured trusted proxy', async () => {
    withConfig({ trustedProxies: ['10.0.0.0/8'] });
    try {
      const response = await app.inject({
        method: 'GET',
        url: '/api/trpc/settings.read',
        remoteAddress: '10.0.0.8',
        headers: {
          'x-forwarded-for': '203.0.113.5, 10.0.0.8',
        },
      });

      expect(response.statusCode).toBe(200);
      const body = response.json().result.data as { currentAdminIp?: string };
      expect(body.currentAdminIp).toBe('203.0.113.5');
    } finally {
      withConfig({ trustedProxies: [] });
    }
  });

  it('rejects proxy token that does not start with sk-', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      payload: {
        proxyToken: 'new-proxy-token-456',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().error.data.code).toBe('BAD_REQUEST');
    expect(response.body).not.toMatch(/198\.51\.100|fixture-password|stack/);
  });

  it('rejects invalid bark url when bark channel is enabled', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      payload: {
        barkEnabled: true,
        barkUrl: 'juricek.chen@gmail.com',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().error.data.code).toBe('BAD_REQUEST');
    expect(response.body).not.toMatch(/198\.51\.100|fixture-password|stack/);
  });

  it('rejects invalid webhook url when webhook channel is enabled', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      payload: {
        webhookEnabled: true,
        webhookUrl: 'not-a-url',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().error.data.code).toBe('BAD_REQUEST');
    expect(response.body).not.toMatch(/198\.51\.100|fixture-password|stack/);
  });

  it('rejects non-boolean webhookEnabled payloads instead of coercing them', async () => {
    withConfig({ webhookEnabled: false });
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      payload: {
        webhookEnabled: 'false',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().error.data.code).toBe('BAD_REQUEST');
    expect(config.webhookEnabled).toBe(false);
  });

  it('rejects telegram config when bot token is missing but telegram is enabled', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      payload: {
        telegramEnabled: true,
        telegramChatId: '-1001234567890',
        telegramBotToken: '',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().error.data.code).toBe('BAD_REQUEST');
    expect(response.body).not.toMatch(/198\.51\.100|fixture-password|stack/);
  });

  it('rejects telegram config when chat id is missing but telegram is enabled', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      payload: {
        telegramEnabled: true,
        telegramBotToken: '123456:telegram-token',
        telegramChatId: '',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().error.data.code).toBe('BAD_REQUEST');
    expect(response.body).not.toMatch(/198\.51\.100|fixture-password|stack/);
  });

  it('persists and returns telegram api base url from runtime settings', async () => {
    const updateResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      payload: {
        telegramApiBaseUrl: 'https://tg-proxy.example.com/custom/',
      },
    });

    expect(updateResponse.statusCode).toBe(200);
    const updated = await read() as { telegramApiBaseUrl?: string };
    expect(updated.telegramApiBaseUrl).toBe('https://tg-proxy.example.com/custom');
    expect(config.telegramApiBaseUrl).toBe('https://tg-proxy.example.com/custom');

    const saved = await db.select().from(schema.settings).where(eq(schema.settings.key, 'telegram_api_base_url')).get();
    expect(saved?.value).toBe(JSON.stringify('https://tg-proxy.example.com/custom'));

    const getResponse = await app.inject({
      method: 'GET',
      url: '/api/trpc/settings.read',
    });
    expect(getResponse.statusCode).toBe(200);
    const runtime = getResponse.json().result.data as { telegramApiBaseUrl?: string };
    expect(runtime.telegramApiBaseUrl).toBe('https://tg-proxy.example.com/custom');
  });

  it('persists and returns telegram message thread id from runtime settings', async () => {
    const updateResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      payload: {
        telegramMessageThreadId: '77',
      },
    });

    expect(updateResponse.statusCode).toBe(200);
    const updated = await read() as { telegramMessageThreadId?: string };
    expect(updated.telegramMessageThreadId).toBe('77');
    expect(config.telegramMessageThreadId).toBe('77');

    const saved = await db.select().from(schema.settings).where(eq(schema.settings.key, 'telegram_message_thread_id')).get();
    expect(saved?.value).toBe(JSON.stringify('77'));

    const getResponse = await app.inject({
      method: 'GET',
      url: '/api/trpc/settings.read',
    });
    expect(getResponse.statusCode).toBe(200);
    const runtime = getResponse.json().result.data as { telegramMessageThreadId?: string };
    expect(runtime.telegramMessageThreadId).toBe('77');
  });

  it('rejects invalid telegram api base url when telegram is enabled', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      payload: {
        telegramEnabled: true,
        telegramBotToken: '123456:telegram-token',
        telegramChatId: '-1001234567890',
        telegramApiBaseUrl: 'not-a-url',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().error.data.code).toBe('BAD_REQUEST');
    expect(response.body).not.toMatch(/198\.51\.100|fixture-password|stack/);
  });

  it('persists and returns telegram use system proxy from runtime settings', async () => {
    const updateResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      payload: {
        telegramUseSystemProxy: true,
      },
    });

    expect(updateResponse.statusCode).toBe(200);
    const updated = await read() as { telegramUseSystemProxy?: boolean };
    expect(updated.telegramUseSystemProxy).toBe(true);
    expect(config.telegramUseSystemProxy).toBe(true);

    const saved = await db.select().from(schema.settings).where(eq(schema.settings.key, 'telegram_use_system_proxy')).get();
    expect(saved?.value).toBe(JSON.stringify(true));

    const getResponse = await app.inject({
      method: 'GET',
      url: '/api/trpc/settings.read',
    });
    expect(getResponse.statusCode).toBe(200);
    const runtime = getResponse.json().result.data as { telegramUseSystemProxy?: boolean };
    expect(runtime.telegramUseSystemProxy).toBe(true);
  });

  it('rejects non-boolean telegram use system proxy payloads instead of coercing them', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      payload: {
        telegramUseSystemProxy: 'false',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().error.data.code).toBe('BAD_REQUEST');
    expect(config.telegramUseSystemProxy).toBe(false);
  });

  it('persists and returns routing fallback unit cost from runtime settings', async () => {
    const updateResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      payload: {
        routingFallbackUnitCost: 0.25,
      },
    });

    expect(updateResponse.statusCode).toBe(200);
    const updated = await read() as { routingFallbackUnitCost?: number };
    expect(updated.routingFallbackUnitCost).toBe(0.25);
    expect(config.routingFallbackUnitCost).toBe(0.25);

    const saved = await db.select().from(schema.settings).where(eq(schema.settings.key, 'routing_fallback_unit_cost')).get();
    expect(saved).toBeTruthy();
    expect(saved?.value).toBe(JSON.stringify(0.25));

    const getResponse = await app.inject({
      method: 'GET',
      url: '/api/trpc/settings.read',
    });
    expect(getResponse.statusCode).toBe(200);
    const runtime = getResponse.json().result.data as { routingFallbackUnitCost?: number };
    expect(runtime.routingFallbackUnitCost).toBe(0.25);
  });

  it('persists and returns token router failure cooldown cap from runtime settings', async () => {
    const updateResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      payload: {
        tokenRouterFailureCooldownMaxSec: 2 * 24 * 60 * 60,
      },
    });

    expect(updateResponse.statusCode).toBe(200);
    const updated = await read() as { tokenRouterFailureCooldownMaxSec?: number };
    expect(updated.tokenRouterFailureCooldownMaxSec).toBe(2 * 24 * 60 * 60);
    expect(config.tokenRouterFailureCooldownMaxSec).toBe(2 * 24 * 60 * 60);

    const saved = await db.select().from(schema.settings).where(eq(schema.settings.key, 'token_router_failure_cooldown_max_sec')).get();
    expect(saved?.value).toBe(JSON.stringify(2 * 24 * 60 * 60));

    const getResponse = await app.inject({
      method: 'GET',
      url: '/api/trpc/settings.read',
    });
    expect(getResponse.statusCode).toBe(200);
    const runtime = getResponse.json().result.data as { tokenRouterFailureCooldownMaxSec?: number };
    expect(runtime.tokenRouterFailureCooldownMaxSec).toBe(2 * 24 * 60 * 60);
  });

  it('clamps token router failure cooldown cap to the supported ceiling', async () => {
    const ninetyDaysSec = 90 * 24 * 60 * 60;
    const thirtyDaysSec = 30 * 24 * 60 * 60;
    const updateResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      payload: {
        tokenRouterFailureCooldownMaxSec: ninetyDaysSec,
      },
    });

    expect(updateResponse.statusCode).toBe(200);
    const updated = await read() as { tokenRouterFailureCooldownMaxSec?: number };
    expect(updated.tokenRouterFailureCooldownMaxSec).toBe(thirtyDaysSec);
    expect(config.tokenRouterFailureCooldownMaxSec).toBe(thirtyDaysSec);

    const saved = await db.select().from(schema.settings).where(eq(schema.settings.key, 'token_router_failure_cooldown_max_sec')).get();
    expect(saved?.value).toBe(JSON.stringify(thirtyDaysSec));
  });

  it('persists and returns first-byte timeout from runtime settings', async () => {
    const updateResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      payload: {
        proxyFirstByteTimeoutSec: 7,
      },
    });

    expect(updateResponse.statusCode).toBe(200);
    const updated = await read() as { proxyFirstByteTimeoutSec?: number };
    expect(updated.proxyFirstByteTimeoutSec).toBe(7);
    expect(config.proxyFirstByteTimeoutSec).toBe(7);

    const saved = await db.select().from(schema.settings).where(eq(schema.settings.key, 'proxy_first_byte_timeout_sec')).get();
    expect(saved?.value).toBe(JSON.stringify(7));

    const getResponse = await app.inject({
      method: 'GET',
      url: '/api/trpc/settings.read',
    });
    expect(getResponse.statusCode).toBe(200);
    const runtime = getResponse.json().result.data as { proxyFirstByteTimeoutSec?: number };
    expect(runtime.proxyFirstByteTimeoutSec).toBe(7);
  });

  it('persists and returns disable cross protocol fallback from runtime settings', async () => {
    const updateResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      payload: {
        disableCrossProtocolFallback: true,
      },
    });

    expect(updateResponse.statusCode).toBe(200);
    const updated = await read() as { disableCrossProtocolFallback?: boolean };
    expect(updated.disableCrossProtocolFallback).toBe(true);
    expect(config.disableCrossProtocolFallback).toBe(true);

    const saved = await db.select().from(schema.settings).where(eq(schema.settings.key, 'disable_cross_protocol_fallback')).get();
    expect(saved?.value).toBe(JSON.stringify(true));

    const getResponse = await app.inject({
      method: 'GET',
      url: '/api/trpc/settings.read',
    });

    expect(getResponse.statusCode).toBe(200);
    const runtime = getResponse.json().result.data as { disableCrossProtocolFallback?: boolean };
    expect(runtime.disableCrossProtocolFallback).toBe(true);
  });

  it('persists and returns system proxy url from runtime settings', async () => {
    const updateResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      payload: {
        systemProxyUrl: 'http://127.0.0.1:7890',
      },
    });

    expect(updateResponse.statusCode).toBe(200);
    const updated = await read() as { systemProxyUrl?: string };
    expect(updated.systemProxyUrl).toBe('http://127.0.0.1:7890');
    expect(config.systemProxyUrl).toBe('http://127.0.0.1:7890');

    const saved = await db.select().from(schema.settings).where(eq(schema.settings.key, 'system_proxy_url')).get();
    expect(saved).toBeTruthy();
    expect(saved?.value).toBe(JSON.stringify('http://127.0.0.1:7890'));

    const getResponse = await app.inject({
      method: 'GET',
      url: '/api/trpc/settings.read',
    });
    expect(getResponse.statusCode).toBe(200);
    const runtime = getResponse.json().result.data as { systemProxyUrl?: string };
    expect(runtime.systemProxyUrl).toBe('http://127.0.0.1:7890');
  });

  it('splits proxy error keywords on newlines and commas when saving runtime settings', async () => {
    const updateResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      payload: {
        proxyErrorKeywords: 'quota exceeded\nbad gateway,too many requests',
        proxyEmptyContentFailEnabled: true,
      },
    });

    expect(updateResponse.statusCode).toBe(200);
    const updated = await read() as {
      proxyErrorKeywords?: string[];
      proxyEmptyContentFailEnabled?: boolean;
    };
    expect(updated.proxyErrorKeywords).toEqual([
      'quota exceeded',
      'bad gateway',
      'too many requests',
    ]);
    expect(updated.proxyEmptyContentFailEnabled).toBe(true);
    expect(config.proxyErrorKeywords).toEqual([
      'quota exceeded',
      'bad gateway',
      'too many requests',
    ]);
    expect(config.proxyEmptyContentFailEnabled).toBe(true);

    const rows = await db.select().from(schema.settings).all();
    const settingsMap = new Map(rows.map((row) => [row.key, row.value]));
    expect(settingsMap.get('proxy_error_keywords')).toBe(JSON.stringify([
      'quota exceeded',
      'bad gateway',
      'too many requests',
    ]));
    expect(settingsMap.get('proxy_empty_content_fail_enabled')).toBe(JSON.stringify(true));

    const getResponse = await app.inject({
      method: 'GET',
      url: '/api/trpc/settings.read',
    });
    expect(getResponse.statusCode).toBe(200);
    const runtime = getResponse.json().result.data as {
      proxyErrorKeywords?: string[];
      proxyEmptyContentFailEnabled?: boolean;
    };
    expect(runtime.proxyErrorKeywords).toEqual([
      'quota exceeded',
      'bad gateway',
      'too many requests',
    ]);
    expect(runtime.proxyEmptyContentFailEnabled).toBe(true);
  });

  it('persists global model and brand filters as JSON arrays', async () => {
    const updateResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      payload: {
        globalAllowedModels: ['model-alpha', ' model-beta ', 'model-alpha', 'model-gamma'],
        globalBlockedBrands: ['Codex', ' Codex ', 'Gemini'],
      },
    });

    expect(updateResponse.statusCode).toBe(200);
    const updated = await read() as {
      globalAllowedModels?: string[];
      globalBlockedBrands?: string[];
    };
    expect(updated.globalAllowedModels).toEqual(['model-alpha', 'model-beta', 'model-gamma']);
    expect(updated.globalBlockedBrands).toEqual(['Codex', 'Gemini']);

    const rows = await db.select().from(schema.settings).all();
    const settingsMap = new Map(rows.map((row) => [row.key, row.value]));
    expect(settingsMap.get('global_allowed_models')).toBe(JSON.stringify(['model-alpha', 'model-beta', 'model-gamma']));
    expect(JSON.parse(settingsMap.get('global_allowed_models') || 'null')).toEqual(['model-alpha', 'model-beta', 'model-gamma']);
    expect(settingsMap.get('global_blocked_brands')).toBe(JSON.stringify(['Codex', 'Gemini']));
    expect(JSON.parse(settingsMap.get('global_blocked_brands') || 'null')).toEqual(['Codex', 'Gemini']);
  });

  it('persists and returns log cleanup settings from runtime settings', async () => {
    const updateResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      payload: {
        logCleanupCron: '15 4 * * *',
        logCleanupUsageLogsEnabled: true,
        logCleanupProgramLogsEnabled: true,
        logCleanupRetentionDays: 14,
      },
    });

    expect(updateResponse.statusCode).toBe(200);
    const updated = await read() as {
      logCleanupCron?: string;
      logCleanupUsageLogsEnabled?: boolean;
      logCleanupProgramLogsEnabled?: boolean;
      logCleanupRetentionDays?: number;
    };
    expect(updated.logCleanupCron).toBe('15 4 * * *');
    expect(updated.logCleanupUsageLogsEnabled).toBe(true);
    expect(updated.logCleanupProgramLogsEnabled).toBe(true);
    expect(updated.logCleanupRetentionDays).toBe(14);
    expect(config.logCleanupCron).toBe('15 4 * * *');
    expect(config.logCleanupUsageLogsEnabled).toBe(true);
    expect(config.logCleanupProgramLogsEnabled).toBe(true);
    expect(config.logCleanupRetentionDays).toBe(14);

    const rows = await db.select().from(schema.settings).all();
    const settingsMap = new Map(rows.map((row) => [row.key, row.value]));
    expect(settingsMap.get('log_cleanup_cron')).toBe(JSON.stringify('15 4 * * *'));
    expect(settingsMap.get('log_cleanup_usage_logs_enabled')).toBe(JSON.stringify(true));
    expect(settingsMap.get('log_cleanup_program_logs_enabled')).toBe(JSON.stringify(true));
    expect(settingsMap.get('log_cleanup_retention_days')).toBe(JSON.stringify(14));

    const getResponse = await app.inject({
      method: 'GET',
      url: '/api/trpc/settings.read',
    });
    expect(getResponse.statusCode).toBe(200);
    const runtime = getResponse.json().result.data as {
      logCleanupCron?: string;
      logCleanupUsageLogsEnabled?: boolean;
      logCleanupProgramLogsEnabled?: boolean;
      logCleanupRetentionDays?: number;
    };
    expect(runtime.logCleanupCron).toBe('15 4 * * *');
    expect(runtime.logCleanupUsageLogsEnabled).toBe(true);
    expect(runtime.logCleanupProgramLogsEnabled).toBe(true);
    expect(runtime.logCleanupRetentionDays).toBe(14);
  });

  it('rejects invalid log cleanup cron and retention days', async () => {
    const invalidCronResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      payload: {
        logCleanupCron: 'invalid cron',
      },
    });
    expect(invalidCronResponse.statusCode).toBe(400);
    expect(invalidCronResponse.json().error.data.code).toBe('BAD_REQUEST');

    const invalidRetentionResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      payload: {
        logCleanupRetentionDays: 0,
      },
    });
    expect(invalidRetentionResponse.statusCode).toBe(400);
    expect(invalidRetentionResponse.json().error.data.code).toBe('BAD_REQUEST');
  });

  it('invalidates cached site proxy resolution when system proxy url changes', async () => {
    await db.insert(schema.sites).values({
      name: 'proxy-site',
      url: 'https://proxy-site.example.com',
      platform: 'new-api',
      useSystemProxy: true,
    }).run();

    const { resolveSiteProxyUrlByRequestUrl } = await import('../services/siteProxy.js');

    const firstUpdate = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      payload: {
        systemProxyUrl: 'http://127.0.0.1:7890',
      },
    });
    expect(firstUpdate.statusCode).toBe(200);
    expect(await resolveSiteProxyUrlByRequestUrl('https://proxy-site.example.com/v1/chat/completions')).toBe('http://127.0.0.1:7890');

    const secondUpdate = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      payload: {
        systemProxyUrl: 'http://127.0.0.1:7891',
      },
    });
    expect(secondUpdate.statusCode).toBe(200);
    expect(await resolveSiteProxyUrlByRequestUrl('https://proxy-site.example.com/v1/chat/completions')).toBe('http://127.0.0.1:7891');
  });

  it('rejects allowlist update that does not include current request IP', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      remoteAddress: '198.51.100.10',
      payload: {
        adminIpAllowlist: ['198.51.100.11'],
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().error.data.code).toBe('BAD_REQUEST');
    expect(response.body).not.toMatch(/198\.51\.100|fixture-password|stack/);

    const saved = await db.select().from(schema.settings).where(eq(schema.settings.key, 'admin_ip_allowlist')).get();
    expect(saved).toBeFalsy();
  });

  it('allows allowlist update when current request IP is included', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      remoteAddress: '198.51.100.10',
      payload: {
        adminIpAllowlist: ['198.51.100.10', '198.51.100.11'],
      },
    });

    expect(response.statusCode).toBe(200);
    const body = await read() as { adminIpAllowlist?: string[] };
    expect(body.adminIpAllowlist).toEqual(['198.51.100.10', '198.51.100.11']);

    const saved = await db.select().from(schema.settings).where(eq(schema.settings.key, 'admin_ip_allowlist')).get();
    expect(saved?.value).toBe(JSON.stringify(['198.51.100.10', '198.51.100.11']));
  });

  it('allows allowlist update when current request IP is covered by a CIDR range', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      remoteAddress: '198.51.100.10',
      payload: {
        adminIpAllowlist: ['198.51.100.0/24'],
      },
    });

    expect(response.statusCode).toBe(200);
    const body = await read() as { adminIpAllowlist?: string[] };
    expect(body.adminIpAllowlist).toEqual(['198.51.100.0/24']);

    const saved = await db.select().from(schema.settings).where(eq(schema.settings.key, 'admin_ip_allowlist')).get();
    expect(saved?.value).toBe(JSON.stringify(['198.51.100.0/24']));
  });

  it('rejects allowlist update when current request IP is outside the CIDR range', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      remoteAddress: '198.51.100.10',
      payload: {
        adminIpAllowlist: ['198.51.101.0/24'],
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().error.data.code).toBe('BAD_REQUEST');
    expect(response.body).not.toMatch(/198\.51\.100|fixture-password|stack/);
  });

  it('rejects allowlist update when it contains malformed CIDR entries', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      remoteAddress: '198.51.100.10',
      payload: {
        adminIpAllowlist: ['198.51.100.0/99'],
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().error.data.code).toBe('BAD_REQUEST');
    expect(response.body).not.toMatch(/198\.51\.100|fixture-password|stack/);
  });

  it('appends event when admin auth token changes', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/credentials.rotate',
      payload: {
        oldToken: 'old-admin-token-123',
        newToken: 'new-admin-token-456',
      },
    });

    expect(response.statusCode).toBe(200);

    const events = await db.select().from(schema.events).all();
    expect(events.length).toBe(1);
    expect(events[0]).toMatchObject({
      type: 'token',
      title: '管理员登录令牌已更新',
      relatedType: 'settings',
    });
  });

  it('rate limits repeated admin auth token changes from the same client ip', async () => {
    for (let attempt = 0; attempt < 3; attempt += 1) {
      const response = await app.inject({
        method: 'POST',
        url: '/api/trpc/credentials.rotate',
        remoteAddress: '198.51.100.12',
        payload: {
          oldToken: config.authToken,
          newToken: `new-admin-token-${attempt}-456`,
        },
      });

      expect(response.statusCode).toBe(200);
    }

    const limited = await app.inject({
      method: 'POST',
      url: '/api/trpc/credentials.rotate',
      remoteAddress: '198.51.100.12',
      payload: {
        oldToken: config.authToken,
        newToken: 'new-admin-token-rate-limit',
      },
    });

    expect(limited.statusCode).toBe(429);
    expect(limited.json().error).toMatchObject({
      data: { code: 'TOO_MANY_REQUESTS' },
      message: '请求过于频繁，请稍后再试',
    });
  });
});
