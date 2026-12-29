import { createRouteApp, migrateTestDb } from '../test-fixtures/tempDb.js';
import { withConfig } from '../test-fixtures/withConfig.js';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { eq } from 'drizzle-orm';

type DbModule = typeof import('../db/index.js');

describe('settings database runtime config api', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const { registerAdminRpc } = await import('./index.js');

    app = await createRouteApp(registerAdminRpc);
  });

  beforeEach(async () => {
    await db.delete(schema.settings).run();
    await db.delete(schema.events).run();

    withConfig({
      dbType: 'sqlite',
      dbUrl: '',
    });
  });

  it('gets runtime database config state', async () => {
    const response = await app.inject({
      method: 'GET',
      url: '/api/trpc/database.state',
    });

    expect(response.statusCode).toBe(200);
    const body = response.json().result.data as {
      active?: { dialect?: string };
      saved?: unknown;
      restartRequired?: boolean;
    };
    expect(body.active?.dialect).toBe('sqlite');
    expect(body.saved).toBeNull();
    expect(body.restartRequired).toBe(false);
  });

  it('saves runtime database config and marks restart required', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/database.save',
      payload: {
        dialect: 'postgres',
        connectionString: 'postgres://metapi:secret@127.0.0.1:5432/postgres',
      },
    });

    expect(response.statusCode).toBe(200);
    const body = response.json().result.data as {
      saved?: { dialect?: string; connection?: string };
      restartRequired?: boolean;
    };
    expect(body.saved?.dialect).toBe('postgres');
    expect(body.saved?.connection).toBe('postgres://127.0.0.1:5432/postgres');
    expect(response.body).not.toContain('secret');
    expect(body.restartRequired).toBe(true);

    const dbType = await db.select().from(schema.settings).where(eq(schema.settings.key, 'db_type')).get();
    const dbUrl = await db.select().from(schema.settings).where(eq(schema.settings.key, 'db_url')).get();
    expect(dbType?.value).toBe(JSON.stringify('postgres'));
    expect(dbUrl?.value).toBe(JSON.stringify('postgres://metapi:secret@127.0.0.1:5432/postgres'));
  });

  it('rejects invalid runtime database config payload', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/database.save',
      payload: {
        dialect: 'postgres',
        connectionString: 'mysql://root:pass@127.0.0.1:3306/mysql',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().error.data.reason).toBe('INVALID_INPUT');
  });

  it('rejects sqlite dialect with network url connection string', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/database.save',
      payload: {
        dialect: 'sqlite',
        connectionString: 'postgres://metapi:secret@127.0.0.1:5432/postgres',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().error.data.reason).toBe('INVALID_INPUT');
  });

  it('saves and loads ssl setting correctly', async () => {
    const putResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/database.save',
      payload: {
        dialect: 'mysql',
        connectionString: 'mysql://root:pass@tidb.example.com:4000/db',
        ssl: true,
      },
    });

    expect(putResponse.statusCode).toBe(200);
    const putBody = putResponse.json().result.data as {
      saved?: { dialect?: string; ssl?: boolean };
    };
    expect(putBody.saved?.ssl).toBe(true);

    const dbSsl = await db.select().from(schema.settings).where(eq(schema.settings.key, 'db_ssl')).get();
    expect(dbSsl?.value).toBe(JSON.stringify(true));

    const getResponse = await app.inject({
      method: 'GET',
      url: '/api/trpc/database.state',
    });
    const getBody = getResponse.json().result.data as {
      saved?: { ssl?: boolean };
    };
    expect(getBody.saved?.ssl).toBe(true);
  });

  it('defaults ssl to false when not provided', async () => {
    const putResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/database.save',
      payload: {
        dialect: 'postgres',
        connectionString: 'postgres://user:pass@db.example.com:5432/mydb',
      },
    });

    expect(putResponse.statusCode).toBe(200);
    const putBody = putResponse.json().result.data as {
      saved?: { ssl?: boolean };
    };
    expect(putBody.saved?.ssl).toBe(false);
  });

  it('rejects non-boolean ssl payload when saving runtime database config', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/database.save',
      payload: {
        dialect: 'postgres',
        connectionString: 'postgres://user:pass@db.example.com:5432/mydb',
        ssl: 'false',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().error.data.code).toBe('BAD_REQUEST');
  });

  it('includes ssl in active runtime state', async () => {
    const response = await app.inject({
      method: 'GET',
      url: '/api/trpc/database.state',
    });

    const body = response.json().result.data as {
      active?: { ssl?: boolean };
    };
    expect(typeof body.active?.ssl).toBe('boolean');
  });
});
