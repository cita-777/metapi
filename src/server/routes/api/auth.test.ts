import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import { withConfig } from '../../test-fixtures/withConfig.js';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';

type DbModule = typeof import('../../db/index.js');

describe('auth routes', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const routesModule = await import('./auth.js');

    app = await createRouteApp(routesModule.authRoutes);
  });

  beforeEach(async () => {
    withConfig({ authToken: 'secret-token' });
    await db.delete(schema.events).run();
    await db.delete(schema.settings).run();
  });

  it('rejects malformed auth change payloads at the route boundary', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/settings/auth/change',
      payload: {
        oldToken: 'secret-token',
        newToken: 123,
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json()).toMatchObject({
      success: false,
      message: 'Invalid newToken. Expected string.',
    });
  });
});
