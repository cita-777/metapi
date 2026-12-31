import { createRouteApp, dataDir, migrateTestDb } from '../test-fixtures/tempDb.js';
import type { FastifyInstance } from 'fastify';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { once } from 'node:events';
import { linkSync } from 'node:fs';
import { createServer } from 'node:net';
import { join } from 'node:path';
import Database from 'better-sqlite3';
import { createTempDir } from '../test-fixtures/tempDir.js';
import { withConfig } from '../test-fixtures/withConfig.js';

type DbModule = typeof import('../db/index.js');

describe('settings database migration api', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const { registerAdminRpc } = await import('./index.js');

    app = await createRouteApp(registerAdminRpc);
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
      url: '/api/trpc/database.test',
      payload: {
        dialect: 'sqlite',
        connectionString: targetPath,
      },
    });

    expect(response.statusCode).toBe(200);
    const body = response.json().result.data as { dialect?: string };
    expect(body.dialect).toBe('sqlite');
  });

  const socketQuery = (path: string) => `?socketPath=${encodeURIComponent(path)}`;
  it.each([
    ['postgres', '编码库名', '', ''],
    ['mysql', '编码库名', '', ''],
    ['mysql', 'socket 点路径', socketQuery(`${dataDir}/mysql.sock`), socketQuery(`${dataDir}/./mysql.sock`)],
  ] as const)('%s 迁移过程和服务都在读取快照和打开目标前拒绝覆盖当前库（%s）', async (dialect, _, source, target) => {
    await expectSelfMigrationRejected(dialect, source, target);
  });

  it.runIf(process.platform === 'linux')('迁移过程和服务都拒绝通过 MySQL socket 的硬链接覆盖当前库', async () => {
    const dir = createTempDir('metapi-sock-');
    const socket = join(dir, 'source.sock');
    const alias = join(dir, 'alias.sock');
    await using server = createServer();
    await once(server.listen(socket), 'listening');
    linkSync(socket, alias);
    await expectSelfMigrationRejected('mysql', socketQuery(socket), socketQuery(alias));
  });

  function withTransaction(transaction: DbModule['db']['transaction']) {
    return new Proxy(db, {
      get: (target, key) => key === 'transaction' ? transaction : Reflect.get(target, key),
    });
  }

  async function expectSelfMigrationRejected(dialect: 'postgres' | 'mysql', source: string, target: string) {
    const { migrateRuntimeDatabase } = await import('../services/adminDatabaseService.js');
    const database = await import('../db/index.js');
    const bootstrap = await import('../db/runtimeSchemaBootstrap.js');
    const transaction = vi.fn().mockRejectedValue(new Error('unexpected snapshot'));
    const sourceDb = vi.spyOn(database, 'db', 'get').mockReturnValue(withTransaction(transaction));
    const create = vi.spyOn(bootstrap, 'createRuntimeSchemaClient').mockRejectedValue(new Error('unexpected connection'));
    withConfig({ dbType: dialect, dbUrl: `${dialect}://app@localhost/metapi${source}` });
    const payload = { dialect, connectionString: `${dialect}://other@localhost/%6Detapi${target}`, overwrite: true };
    try {
      const response = await app.inject({ method: 'POST', url: '/api/trpc/database.migrate', payload });
      expect(response.statusCode).toBe(409);
      expect.soft(response.json().error).toMatchObject({ message: '不能将当前数据库迁移到自身' });
      await expect.soft(migrateRuntimeDatabase(payload)).rejects.toMatchObject({ statusCode: 409, message: '不能将当前数据库迁移到自身' });
      expect(transaction).not.toHaveBeenCalled();
      expect(create).not.toHaveBeenCalled();
    } finally {
      sourceDb.mockRestore();
      create.mockRestore();
    }
  }

  describe('MySQL 实际连接身份', () => {
    const tcp = 'mysql://app@localhost:3306/metapi';
    const socketPath = join(dataDir, 'mysql.sock');
    const socket = `mysql://other@localhost:3306/%6Detapi${socketQuery(socketPath)}`;
    const alias = `mysql://other@unused.invalid:4321/metapi${socketQuery(JSON.stringify(socketPath))}`;
    const instance = { server_uuid: '06aa2c87-c59f-4f84-8e09-9c6a67b53ba6' };
    const otherInstance = { server_uuid: '2f4bdc78-d9c7-491d-98bb-d240a97e3b84' };
    const dbName = (name: string | null) => name && Buffer.from(name).toString('hex').toUpperCase();
    type Variables = Record<string, string>;

    afterEach(() => { vi.restoreAllMocks(); });

    async function mockMigration(active: string, source: Variables = instance, target: Variables = instance, name: string | null = 'metapi') {
      const database = await import('../db/index.js');
      const bootstrap = await import('../db/runtimeSchemaBootstrap.js');
      const compatibility = await import('../services/updateCenterDatabaseCompatibility.js');
      withConfig({ dbType: 'mysql', dbUrl: active });
      const variables = (values: Variables) =>
        Object.entries(values).map(([Variable_name, Value]) => ({ Variable_name, Value }));
      const select = vi.fn(() => ({ from: () => ({ all: async () => [] }) }));
      const transaction = vi.fn(async (run) => run({
        select,
        execute: vi.fn().mockResolvedValueOnce([{ db_name: dbName('metapi') }]).mockResolvedValueOnce(variables(source)),
      }));
      vi.spyOn(database, 'db', 'get').mockReturnValue(withTransaction(transaction));
      const write = vi.fn();
      const client = {
        dialect: 'mysql' as const, connectionString: '', ssl: false,
        begin: vi.fn(), commit: vi.fn(), rollback: vi.fn(), close: vi.fn(), queryScalar: vi.fn().mockResolvedValue(0),
        execute: vi.fn(async (statement: string) => {
          if (/^SELECT .*DATABASE\(\)/i.test(statement.trim())) return [[{ db_name: dbName(name) }], []];
          if (/^SHOW GLOBAL VARIABLES/i.test(statement.trim())) return [variables(target), []];
          return write(statement);
        }),
      };
      const open = vi.spyOn(bootstrap, 'createRuntimeSchemaClient').mockResolvedValue(client);
      const prepare = vi.spyOn(compatibility, 'prepareUpdateCenterDatabaseAttempt').mockResolvedValue();
      const ddl = vi.spyOn(bootstrap, 'ensureRuntimeDatabaseSchema').mockResolvedValue();
      async function expectRejected(connectionString: string, options: { overwrite?: boolean }, message: string) {
        const { migrateRuntimeDatabase } = await import('../services/adminDatabaseService.js');
        const payload = { dialect: 'mysql', connectionString, ...options };
        const response = await app.inject({ method: 'POST', url: '/api/trpc/database.migrate', payload });
        expect(response.statusCode).toBe(409);
        expect(response.json().error).toMatchObject({ message });
        await expect(migrateRuntimeDatabase(payload)).rejects.toMatchObject({ statusCode: 409, message });
        expect(select).not.toHaveBeenCalled();
        expect(prepare).not.toHaveBeenCalled();
        expect(ddl).not.toHaveBeenCalled();
        expect(client.begin).not.toHaveBeenCalled();
        expect(write).not.toHaveBeenCalled();
        expect(await db.select().from(schema.events).all()).toEqual([]);
      }
      return { open, client, select, prepare, ddl, expectRejected };
    }

    it.each([
      ['TCP 到 socket', tcp, socket, { overwrite: true }],
      ['socket 到 TCP', socket, tcp, {}],
      ['忽略 socket 地址中的主机和端口', tcp, alias, {}],
      ['忽略源 socket 地址中的主机和端口', alias, tcp, { overwrite: true }],
      ['TCP 主机别名', tcp, 'mysql://other@127.0.0.1/metapi', { overwrite: false }],
    ] as const)('两个入口拒绝同库迁移，且不写升级记录、结构或数据（%s）', async (_, active, target, options) => {
      const { client, expectRejected } = await mockMigration(active);
      await expectRejected(target, options, '不能将当前数据库迁移到自身');
      expect(client.close).toHaveBeenCalledTimes(2);
    });

    it.each(['缺少实例标识', '未选库', '连接失败', '查询失败'] as const)('两个入口在%s时安全停止且不泄露凭据', async (reason) => {
      const { open, client, expectRejected } = await mockMigration(tcp, instance, {}, reason === '未选库' ? null : 'metapi');
      const failure = new Error('mysql://user:private@db/metapi?password=private');
      if (reason === '连接失败') open.mockRejectedValue(failure);
      if (reason === '查询失败') client.execute.mockRejectedValue(failure);
      await expectRejected(socket, { overwrite: true }, '无法确认目标数据库与当前数据库不同，已停止迁移');
      expect(client.close).toHaveBeenCalledTimes(reason === '连接失败' ? 0 : 2);
    });

    it('核实目标后读取快照失败时如实报错，不写入目标或泄露驱动错误', async () => {
      const { select, client, prepare, ddl } = await mockMigration(tcp, instance, otherInstance);
      select.mockImplementationOnce(() => { throw new Error('mysql://app:private@localhost/metapi'); });
      const response = await app.inject({
        method: 'POST', url: '/api/trpc/database.migrate', payload: { dialect: 'mysql', connectionString: socket },
      });
      expect(response.statusCode).toBe(500);
      expect(response.json().error).toMatchObject({ message: '数据库迁移失败' });
      expect(response.body).not.toContain('private');
      expect(prepare).not.toHaveBeenCalled();
      expect(ddl).not.toHaveBeenCalled();
      expect(client.begin).not.toHaveBeenCalled();
      expect(client.close).toHaveBeenCalledOnce();
    });

    it.each([
      ['同名库不同实例', tcp, socket, instance, otherInstance, 'metapi'],
      ['独立套接字', socket, tcp + socketQuery(join(dataDir, 'other.sock')), instance, otherInstance, 'metapi'],
      ['MariaDB 无 server_uuid', socket, tcp, { server_uid: 'first' }, { server_uid: 'second' }, 'metapi'],
      ['同实例不同库', tcp, socket.replace('%6Detapi', '%256Detapi'), instance, instance, '%6Detapi'],
      ['不同库且实例标识不可用', socket, tcp.replace('/metapi', '/archive'), {}, {}, 'archive'],
    ] as const)('%s 时可继续迁移，复用已核对的目标连接', async (_, active, url, from, to, name) => {
      const { open, client, prepare, ddl } = await mockMigration(active, from, to, name);
      const address = new URL(url);
      address.password = 'private';
      address.searchParams.set('password1', 'private');
      const response = await app.inject({
        method: 'POST', url: '/api/trpc/database.migrate', payload: { dialect: 'mysql', connectionString: address.href, overwrite: true },
      });
      expect(response.statusCode).toBe(200);
      expect(response.body).not.toContain('private');
      expect(open).toHaveBeenCalledOnce();
      expect(prepare).toHaveBeenCalledOnce();
      expect(ddl).toHaveBeenCalledWith(client);
      expect(client.commit).toHaveBeenCalledOnce();
      expect(client.close).toHaveBeenCalledOnce();
    });
  });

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

    await db.insert(schema.settings).values([
      { key: 'routing_fallback_unit_cost', value: JSON.stringify(0.25) },
      { key: 'db_type', value: JSON.stringify('sqlite') },
      { key: 'db_url', value: JSON.stringify('prior.db') },
      { key: 'db_ssl', value: JSON.stringify(false) },
    ]).run();

    const targetPath = join(dataDir, 'target-migrate.db');
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/database.migrate',
      payload: {
        dialect: 'sqlite',
        connectionString: targetPath,
        overwrite: true,
      },
    });

    expect(response.statusCode).toBe(200);
    const body = response.json().result.data as { rows?: Record<string, number> };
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
      url: '/api/trpc/database.migrate',
      payload: {
        dialect: 'sqlite',
        connectionString: targetPath,
        overwrite: 'false',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().error.data.code).toBe('BAD_REQUEST');
  });
});
