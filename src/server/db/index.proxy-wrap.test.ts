import { openTestDb } from '../test-fixtures/tempDb.js';
import pg from 'pg';
import { sql } from 'drizzle-orm';
import { assert, beforeAll, describe, expect, it, vi } from 'vitest';

type DbModule = typeof import('./index.js');

// 这些方法由 Proxy 的 get 动态提供，不是查询对象自身的属性。
function callShim(query: object, name: 'all' | 'get' | 'run'): Promise<unknown> {
  const method: unknown = Reflect.get(query, name);
  assert(typeof method === 'function');
  return method.call(query);
}

describe('db proxy query wrapper', () => {
  let testUtils: DbModule['__dbProxyTestUtils'];

  beforeAll(async () => {
    const dbModule = await openTestDb();
    testUtils = dbModule.__dbProxyTestUtils;
  });

  it('SQLite 原生查询拒绝不安全整数，保留 REAL 与文本', async () => {
    const { db } = await openTestDb();
    expect(await db.all(sql`select 9007199254740991, 1e20, '9007199254740993'`))
      .toEqual([[Number.MAX_SAFE_INTEGER, 1e20, '9007199254740993']]);
    await expect(db.get(sql`select 9007199254740993`)).rejects.toThrow();
  });

  it('wraps thenable query builders and provides all/get shims', async () => {
    const execute = vi.fn(async () => [{ id: 1, name: 'demo' }]);
    const queryLike = {
      execute,
      where() {
        return this;
      },
      then(onFulfilled: (v: unknown) => unknown, onRejected?: (e: unknown) => unknown) {
        return Promise.resolve(execute()).then(onFulfilled, onRejected);
      },
    };

    expect(testUtils.shouldWrapObject(queryLike)).toBe(true);
    const wrapped = testUtils.wrapQueryLike(queryLike).where();
    const rows = await callShim(wrapped, 'all');
    const row = await callShim(wrapped, 'get');

    expect(execute).toHaveBeenCalledTimes(2);
    expect(rows).toEqual([{ id: 1, name: 'demo' }]);
    expect(row).toEqual({ id: 1, name: 'demo' });
  });

  it('provides run shim for thenable query builders', async () => {
    const execute = vi.fn(async () => [{ changes: 3, lastInsertRowid: 9 }]);
    const queryLike = {
      execute,
      then(onFulfilled: (v: unknown) => unknown, onRejected?: (e: unknown) => unknown) {
        return Promise.resolve(execute()).then(onFulfilled, onRejected);
      },
    };

    const wrapped = testUtils.wrapQueryLike(queryLike);
    const runResult = await callShim(wrapped, 'run');

    expect(execute).toHaveBeenCalledTimes(1);
    expect(runResult).toEqual({ changes: 3, lastInsertRowid: 9 });
    expect(testUtils.shouldWrapObject(Promise.resolve())).toBe(false);
  });

  it.each([
    ['insert into "sites" ("name") values ($1)', ['demo'], 42],
    ['insert into "oauth_route_units" ("site_id", "provider", "name") values ($1, $2, $3)', [1, 'codex', 'pool-a'], 7],
  ] as const)('returns the Postgres insert id for %s', async (text, values, id) => {
    const query = vi.fn(async () => ({ rows: [{ id }], rowCount: 1 }));
    const executor = Object.assign(new pg.Pool(), { query });
    const result = await testUtils.pgProxyQuery(executor, text, [...values], 'execute');

    expect(query).toHaveBeenCalledWith({ text: text + ' returning id', values });
    expect(result).toEqual({ rows: [{ changes: 1, lastInsertRowid: id }] });
  });

  it('builds mysql pool options with jsonStrings enabled', () => {
    expect(testUtils.buildMysqlPoolOptions('mysql://root:pass@db.example.com:3306/metapi', false)).toEqual({
      uri: 'mysql://root:pass@db.example.com:3306/metapi',
      supportBigNumbers: true,
      bigNumberStrings: true,
      typeCast: expect.any(Function),
      jsonStrings: true,
    });
    expect(testUtils.buildMysqlPoolOptions('mysql://root:pass@db.example.com:3306/metapi', true)).toMatchObject({
      uri: 'mysql://root:pass@db.example.com:3306/metapi',
      jsonStrings: true,
      ssl: { rejectUnauthorized: true, verifyIdentity: true },
    });
  });

  it('builds postgres pool options with ssl when requested', () => {
    expect(testUtils.buildPostgresPoolOptions('postgres://user:pass@db.example.com:5432/metapi', false)).toEqual({
      connectionString: 'postgres://user:pass@db.example.com:5432/metapi',
      types: { getTypeParser: expect.any(Function) },
    });
    expect(testUtils.buildPostgresPoolOptions('postgres://user:pass@db.example.com:5432/metapi', true)).toMatchObject({
      connectionString: 'postgres://user:pass@db.example.com:5432/metapi',
      ssl: { rejectUnauthorized: true },
    });
  });


});
