import { createRouteApp, dataDir, migrateTestDb } from '../../test-fixtures/tempDb.js';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { once } from 'node:events';
import { linkSync } from 'node:fs';
import { createServer } from 'node:net';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { createTempDir } from '../../test-fixtures/tempDir.js';
import { withConfig } from '../../test-fixtures/withConfig.js';

type DbModule = typeof import('../../db/index.js');

describe('settings database migration api', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const settingsRoutesModule = await import('./settings.js');

    app = await createRouteApp(settingsRoutesModule.settingsRoutes);
  });

  beforeEach(async () => {
    await db.delete(schema.routeChannels).run();
    await db.delete(schema.tokenRoutes).run();
    await db.delete(schema.accountTokens).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();
    await db.delete(schema.settings).run();
    await db.delete(schema.events).run();
  });

  it('tests sqlite target connection from settings api', async () => {
    const targetPath = join(dataDir, 'target-connect.db');
    const response = await app.inject({
      method: 'POST',
      url: '/api/settings/database/test-connection',
      payload: {
        dialect: 'sqlite',
        connectionString: targetPath,
      },
    });

    expect(response.statusCode).toBe(200);
    const body = response.json() as { success?: boolean; dialect?: string };
    expect(body.success).toBe(true);
    expect(body.dialect).toBe('sqlite');
  });

  const socketQuery = (path: string) => `?socketPath=${encodeURIComponent(path)}`;
  it.each([
    ['postgres', '编码库名', '', ''],
    ['mysql', '编码库名', '', ''],
    ['mysql', 'socket 点路径', socketQuery(`${dataDir}/mysql.sock`), socketQuery(`${dataDir}/./mysql.sock`)],
  ] as const)('%s 两个迁移入口都在读取快照和打开目标前拒绝覆盖当前库（%s）', async (dialect, _, source, target) => {
    await expectSelfMigrationRejected(dialect, source, target);
  });

  it.runIf(process.platform === 'linux')('两个迁移入口都拒绝通过 MySQL socket 的硬链接覆盖当前库', async () => {
    const dir = createTempDir('metapi-sock-');
    const socket = join(dir, 'source.sock');
    const alias = join(dir, 'alias.sock');
    await using server = createServer();
    await once(server.listen(socket), 'listening');
    linkSync(socket, alias);
    await expectSelfMigrationRejected('mysql', socketQuery(socket), socketQuery(alias));
  });

  async function expectSelfMigrationRejected(dialect: 'postgres' | 'mysql', source: string, target: string) {
    const { migrateRuntimeDatabase } = await import('../../services/adminDatabaseService.js');
    const database = await import('../../db/index.js');
    const bootstrap = await import('../../db/runtimeSchemaBootstrap.js');
    const transaction = vi.fn().mockRejectedValue(new Error('unexpected snapshot'));
    const sourceDb = vi.spyOn(database, 'db', 'get').mockReturnValue({ transaction });
    const create = vi.spyOn(bootstrap, 'createRuntimeSchemaClient').mockRejectedValue(new Error('unexpected connection'));
    withConfig({ dbType: dialect, dbUrl: `${dialect}://app@localhost/metapi${source}` });
    const payload = { dialect, connectionString: `${dialect}://other@localhost/%6Detapi${target}`, overwrite: true };
    try {
      const response = await app.inject({ method: 'POST', url: '/api/settings/database/migrate', payload });
      expect(response.statusCode).toBe(400);
      expect.soft(response.json()).toEqual({ success: false, message: '不能将当前数据库迁移到自身' });
      await expect.soft(migrateRuntimeDatabase(payload)).rejects.toMatchObject({ statusCode: 409, message: '不能将当前数据库迁移到自身' });
      expect(transaction).not.toHaveBeenCalled();
      expect(create).not.toHaveBeenCalled();
    } finally {
      sourceDb.mockRestore();
      create.mockRestore();
    }
  }

  it('migrates current sqlite data to another sqlite file via settings api', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'Target Site',
      url: 'https://example.com',
      platform: 'new-api',
      status: 'active',
      proxyUrl: null,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'u1',
      accessToken: 'token-1',
      apiToken: null,
      status: 'active',
      checkinEnabled: true,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    }).returning().get();

    await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'default',
      token: 'sk-test',
      source: 'manual',
      enabled: true,
      isDefault: true,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    }).run();

    await db.insert(schema.tokenRoutes).values({
      modelPattern: 'gpt-4o-mini',
      modelMapping: null,
      enabled: true,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    }).run();

    await db.insert(schema.settings).values({
      key: 'routing_fallback_unit_cost',
      value: JSON.stringify(0.25),
    }).run();

    const targetPath = join(dataDir, 'target-migrate.db');
    const response = await app.inject({
      method: 'POST',
      url: '/api/settings/database/migrate',
      payload: {
        dialect: 'sqlite',
        connectionString: targetPath,
        overwrite: true,
      },
    });

    expect(response.statusCode).toBe(200);
    const body = response.json() as { success?: boolean; rows?: Record<string, number> };
    expect(body.success).toBe(true);
    expect(body.rows?.sites).toBe(1);
    expect(body.rows?.accounts).toBe(1);
    expect(body.rows?.accountTokens).toBe(1);
    expect(body.rows?.settings).toBe(1);

    const targetDb = new Database(targetPath);
    try {
      const targetSites = targetDb.prepare('SELECT COUNT(*) AS cnt FROM sites').get() as { cnt: number };
      const targetAccounts = targetDb.prepare('SELECT COUNT(*) AS cnt FROM accounts').get() as { cnt: number };
      const targetSettings = targetDb.prepare('SELECT COUNT(*) AS cnt FROM settings').get() as { cnt: number };

      expect(targetSites.cnt).toBe(1);
      expect(targetAccounts.cnt).toBe(1);
      expect(targetSettings.cnt).toBe(1);
    } finally {
      targetDb.close();
    }
  });

  it('rejects non-boolean overwrite payload when migrating through settings api', async () => {
    const targetPath = join(dataDir, 'target-migrate-invalid.db');
    const response = await app.inject({
      method: 'POST',
      url: '/api/settings/database/migrate',
      payload: {
        dialect: 'sqlite',
        connectionString: targetPath,
        overwrite: 'false',
      },
    });

    expect(response.statusCode).toBe(400);
    expect((response.json() as { message?: string }).message).toContain('覆盖模式');
  });
});
