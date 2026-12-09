import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import { fetchMock } from '../../test-fixtures/undiciMock.js';
import type { FastifyInstance } from 'fastify';
import { beforeAll, describe, expect, it, vi } from 'vitest';

import { seedSelectedChannel, resolveUsage, insertProxyLog } from '../../test-fixtures/proxyRouteMocks.js';

vi.mock('../../proxy-core/firstByteTimeout.js', () => ({
  fetchWithObservedFirstByte: (runner: () => Promise<Response>) => runner(),
  getObservedResponseMeta: () => ({ firstByteLatencyMs: 14 }),
}));

describe('/v1/embeddings usage source logging', () => {
  let app: FastifyInstance;

  beforeAll(async () => {
    await migrateTestDb();
    const routesModule = await import('./embeddings.js');

    app = await createRouteApp(routesModule.embeddingsProxyRoute);
  });

  it('stores usage source metadata on successful embedding logs', async () => {
    await seedSelectedChannel('text-embedding-3-large', ['https://api-a.example.com']);
    resolveUsage.mockResolvedValue({
      promptTokens: 3,
      completionTokens: 4,
      totalTokens: 7,
      usageSource: 'self-log',
    });

    fetchMock.mockResolvedValue(new Response(JSON.stringify({
      object: 'list',
      data: [
        {
          object: 'embedding',
          embedding: [0.1, 0.2],
          index: 0,
        },
      ],
      model: 'text-embedding-3-large',
      usage: {
        prompt_tokens: 1,
        total_tokens: 1,
      },
    }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    }));

    const response = await app.inject({
      method: 'POST',
      url: '/v1/embeddings',
      headers: {
        authorization: 'Bearer sk-downstream',
      },
      payload: {
        model: 'text-embedding-3-large',
        input: 'hello',
      },
    });

    expect(response.statusCode).toBe(200);
    expect(insertProxyLog).toHaveBeenCalledWith(expect.objectContaining({
      status: 'success',
      firstByteLatencyMs: 14,
      errorMessage: expect.stringContaining('[usage:self-log]'),
    }));
  });
});
