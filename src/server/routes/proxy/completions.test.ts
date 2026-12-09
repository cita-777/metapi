import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import { fetchMock } from '../../test-fixtures/undiciMock.js';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { asc, eq } from 'drizzle-orm';

import { insertProxyLog, resolveUsage, seedSelectedChannel, tokenRouter } from '../../test-fixtures/proxyRouteMocks.js';

type DbModule = typeof import('../../db/index.js');

describe('/v1/completions', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const routesModule = await import('./completions.js');

    app = await createRouteApp(routesModule.completionsProxyRoute);
  });

  beforeEach(async () => {
    vi.resetAllMocks();
    await db.delete(schema.sites).run();
  });

  it('cools down a retryable failed endpoint and retries the next endpoint within the same site', async () => {
    const site = await seedSelectedChannel('gpt-4o-mini', ['https://api-a.example.com', 'https://api-b.example.com']);
    resolveUsage.mockResolvedValue({
      promptTokens: 1,
      completionTokens: 2,
      totalTokens: 3,
    });
    tokenRouter.selectNextChannel.mockResolvedValue(null);

    fetchMock
      .mockResolvedValueOnce(new Response('bad gateway', { status: 502 }))
      .mockResolvedValueOnce(new Response(JSON.stringify({
        id: 'cmpl-ok',
        object: 'text_completion',
        choices: [{ text: 'ok' }],
        usage: {
          prompt_tokens: 1,
          completion_tokens: 2,
          total_tokens: 3,
        },
      }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }));

    const response = await app.inject({
      method: 'POST',
      url: '/v1/completions',
      headers: {
        authorization: 'Bearer sk-downstream',
      },
      payload: {
        model: 'gpt-4o-mini',
        prompt: 'hello',
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      id: 'cmpl-ok',
      object: 'text_completion',
    });
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(String(fetchMock.mock.calls[0]?.[0] || '')).toBe('https://api-a.example.com/v1/completions');
    expect(String(fetchMock.mock.calls[1]?.[0] || '')).toBe('https://api-b.example.com/v1/completions');
    expect(tokenRouter.selectNextChannel).not.toHaveBeenCalled();
    expect(tokenRouter.recordFailure).not.toHaveBeenCalled();
    expect(tokenRouter.recordSuccess).toHaveBeenCalledTimes(1);

    const storedEndpoints = await db.select().from(schema.siteApiEndpoints)
      .where(eq(schema.siteApiEndpoints.siteId, site.id))
      .orderBy(asc(schema.siteApiEndpoints.sortOrder), asc(schema.siteApiEndpoints.id))
      .all();
    expect(storedEndpoints[0]).toMatchObject({
      url: 'https://api-a.example.com',
      lastFailureReason: 'HTTP 502: bad gateway',
    });
    expect(storedEndpoints[0]?.cooldownUntil).toBeTruthy();
    expect(storedEndpoints[1]).toMatchObject({
      url: 'https://api-b.example.com',
    });
    expect(storedEndpoints[1]?.lastSelectedAt).toBeTruthy();
  });

  it('stores usage source metadata on successful completion logs', async () => {
    await seedSelectedChannel('gpt-4o-mini', ['https://api-a.example.com']);
    resolveUsage.mockResolvedValue({
      promptTokens: 3,
      completionTokens: 4,
      totalTokens: 7,
      usageSource: 'self-log',
    });

    fetchMock.mockResolvedValue(new Response(JSON.stringify({
      id: 'cmpl-ok',
      object: 'text_completion',
      choices: [{ text: 'ok' }],
      usage: {
        prompt_tokens: 1,
        completion_tokens: 2,
        total_tokens: 3,
      },
    }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    }));

    const response = await app.inject({
      method: 'POST',
      url: '/v1/completions',
      headers: {
        authorization: 'Bearer sk-downstream',
      },
      payload: {
        model: 'gpt-4o-mini',
        prompt: 'hello',
      },
    });

    expect(response.statusCode).toBe(200);
    expect(insertProxyLog).toHaveBeenCalledWith(expect.objectContaining({
      status: 'success',
      errorMessage: expect.stringContaining('[usage:self-log]'),
    }));
  });
});
