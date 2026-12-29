import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { rootCertificates } from 'node:tls';
import mysql from 'mysql2/promise';
import pg from 'pg';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { buildConfig, config } from '../config.js';
import { createTempDir } from '../test-fixtures/tempDir.js';
import { buildMysqlConnectionOptions, buildPostgresConnectionOptions } from './databaseConnectionOptions.js';
import { createRuntimeSchemaClient } from './runtimeSchemaBootstrap.js';
import { introspectLiveSchema, materializeFreshSchema, type SchemaIntrospectionInput } from './schemaIntrospection.js';

const originalCaPath = config.dbSslCaPath;
beforeEach(() => { config.dbSslCaPath = ''; });
afterEach(() => {
  config.dbSslCaPath = originalCaPath;
  vi.restoreAllMocks();
});

describe('数据库 TLS 校验', () => {
  const stop = new Error('在连接前停止');
  const paths = [
    ['运行库初始化与迁移', createRuntimeSchemaClient],
    ['读取表结构', introspectLiveSchema],
    ['执行建表与升级语句', (input: SchemaIntrospectionInput) => materializeFreshSchema(input.dialect, input)],
  ] as const;

  it.each(paths)('MySQL %s 校验服务器证书和主机名', async (_, connect) => {
    const create = vi.spyOn(mysql, 'createConnection').mockRejectedValue(stop);
    const connectionString = 'mysql://db.example.com/metapi';
    await expect(connect({ dialect: 'mysql', connectionString, ssl: true })).rejects.toBe(stop);
    expect(create).toHaveBeenCalledWith(expect.objectContaining({
      uri: connectionString,
      ssl: expect.objectContaining({ rejectUnauthorized: true, verifyIdentity: true }),
    }));
  });

  it.each(paths)('PostgreSQL %s 在驱动解析连接串后仍校验证书', async (_, connect) => {
    const open = vi.spyOn(pg.Client.prototype, 'connect').mockImplementation(async () => { throw stop; });
    const connectionString = 'postgres://db.example.com/metapi?sslmode=disable';
    await expect(connect({ dialect: 'postgres', connectionString, ssl: true })).rejects.toBe(stop);
    expect(open.mock.contexts[0]).toMatchObject({ ssl: { rejectUnauthorized: true } });
  });

  it('MySQL 保留连接串中的 CA 和其他连接参数，强制验证服务器身份', async () => {
    const url = new URL('mysql://db.example.com/metapi?charset=utf8mb4');
    url.searchParams.set('ssl', JSON.stringify({ ca: rootCertificates[0], rejectUnauthorized: false, verifyIdentity: false }));
    const pool = mysql.createPool(buildMysqlConnectionOptions(url.href, true));
    try {
      expect(pool.pool.config).toMatchObject({
        connectionConfig: {
          database: 'metapi',
          ssl: { ca: rootCertificates[0], rejectUnauthorized: true, verifyIdentity: true },
        },
      });
    } finally {
      await pool.end();
    }
  });

  it('PostgreSQL JSON 解析器只作用于项目连接，不污染默认驱动', () => {
    const url = 'postgres://127.0.0.1:1/metapi';
    const scoped = new pg.Client(buildPostgresConnectionOptions(url, false));
    const plain = new pg.Client({ connectionString: url });
    for (const oid of [pg.types.builtins.JSON, pg.types.builtins.JSONB]) {
      expect(scoped.getTypeParser(oid, 'text')('{"ok":true}')).toBe('{"ok":true}');
      expect(scoped.getTypeParser(oid, 'text')('9007199254740993')).toBe('9007199254740993');
      expect(plain.getTypeParser(oid, 'text')('{"ok":true}')).toEqual({ ok: true });
      expect(scoped.getTypeParser(oid, 'binary')).toBe(plain.getTypeParser(oid, 'binary'));
    }
  });

  it.each([
    'ssl=0',
    'ssl=no-verify',
    'sslmode=verify-full&sslmode=no-verify',
    'sslmode=require&uselibpqcompat=true',
    'sslmode=verify-ca&uselibpqcompat=true',
    'sslnegotiation=direct',
  ])('PostgreSQL 解析 %s 后仍启用完整校验并保留其他连接参数', (query) => {
    const url = `postgresql://app@db.example.com:5433/metapi?application_name=local%20test&${query}`;
    const options = buildPostgresConnectionOptions(url, true);
    const client = new pg.Client(options);
    expect(client).toMatchObject({
      host: 'db.example.com', user: 'app', port: 5433, database: 'metapi',
      ssl: { rejectUnauthorized: true },
      sslNegotiation: query === 'sslnegotiation=direct' ? 'direct' : 'postgres',
      connectionParameters: { application_name: 'local test' },
    });
    expect(client.ssl).not.toHaveProperty('checkServerIdentity');
  });

  it('PostgreSQL 保留连接串中指定的根证书和客户端证书', () => {
    const dir = createTempDir('metapi-db-certs-');
    const url = new URL('postgres://db.example.com/metapi?sslmode=verify-ca&uselibpqcompat=true');
    for (const name of ['sslrootcert', 'sslcert', 'sslkey']) {
      const path = join(dir, name);
      writeFileSync(path, name);
      url.searchParams.set(name, path);
    }
    const client = new pg.Client(buildPostgresConnectionOptions(url.href, true));
    expect(client.ssl).toMatchObject({ ca: 'sslrootcert', cert: 'sslcert', key: 'sslkey', rejectUnauthorized: true });
    expect(client.ssl).not.toHaveProperty('checkServerIdentity');
  });

  it('DB_SSL_CA_PATH 只配置数据库信任的 CA，并优先于连接串', () => {
    const path = join(createTempDir('metapi-db-ca-'), 'ca.pem');
    writeFileSync(path, rootCertificates[0]);
    config.dbSslCaPath = buildConfig({ DB_SSL_CA_PATH: `  ${path}  ` }).dbSslCaPath;
    const mysqlUrl = 'mysql://db.example.com/metapi?ssl={"ca":"from-url"}';
    const pgUrl = 'postgres://db.example.com/metapi?sslrootcert=unused.pem';
    expect(buildMysqlConnectionOptions(mysqlUrl, true).ssl).toEqual({
      ca: rootCertificates[0], rejectUnauthorized: true, verifyIdentity: true,
    });
    expect(new pg.Client(buildPostgresConnectionOptions(pgUrl, true)).ssl).toEqual({
      ca: rootCertificates[0], rejectUnauthorized: true,
    });
  });

  it('CA 文件缺失或为空时停止连接，关闭 SSL 开关时保留原连接串', () => {
    const mysqlUrl = 'mysql://db.example.com/metapi?ssl={"rejectUnauthorized":true}';
    const pgUrl = 'postgres://db.example.com/metapi?sslmode=verify-full';
    config.dbSslCaPath = join(createTempDir('metapi-db-ca-'), 'missing.pem');
    expect(buildMysqlConnectionOptions(mysqlUrl, false)).toMatchObject({ uri: mysqlUrl, typeCast: expect.any(Function) });
    expect(buildPostgresConnectionOptions(pgUrl, false)).toMatchObject({ connectionString: pgUrl, types: expect.any(Object) });
    expect(() => buildMysqlConnectionOptions(mysqlUrl, true)).toThrow(/DB_SSL_CA_PATH/);
    writeFileSync(config.dbSslCaPath, '  ');
    expect(() => buildPostgresConnectionOptions(pgUrl, true)).toThrow(/DB_SSL_CA_PATH/);
  });
});
