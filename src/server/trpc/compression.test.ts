import { createRouteApp, migrateTestDb } from '../test-fixtures/tempDb.js';
import { promisify } from 'node:util';
import { brotliDecompress, gunzip } from 'node:zlib';
import cors from '@fastify/cors';
import type { FastifyInstance } from 'fastify';
import { beforeAll, expect, it } from 'vitest';
import { responseCompressionHook } from '../middleware/responseCompression.js';

let app: FastifyInstance;

beforeAll(async () => {
  const { db, schema } = await migrateTestDb();
  const rows = Array.from({ length: 20 }, (_, i) => `路由-${i}`);
  await db.insert(schema.tokenRoutes).values(rows.map(modelPattern => ({ modelPattern }))).run();
  await db.insert(schema.events).values(rows.map(title => ({ type: 'test', title }))).run();
  app = await createRouteApp();
  app.addHook('onSend', responseCompressionHook);
  await app.register(cors, { origin: true });
  await app.register((await import('./index.js')).registerAdminRpc);
});

it.each([
  ['routes.list', 'br, gzip', 'br'],
  ['messages.events', 'gzip', 'gzip'],
])('管理查询 %s 只改变传输编码，保留 JSON 字节和缓存策略', async (name, accept, encoding) => {
  const read = (value: string) => app.inject({
    url: '/api/trpc/' + name, headers: { 'accept-encoding': value },
    ...(name === 'messages.events' ? { method: 'POST' as const, payload: {} } : {}),
  });
  const plain = await read('identity');
  const encoded = await read(accept);
  expect(plain.headers['content-encoding']).toBeUndefined();
  expect(plain.rawPayload.length).toBeGreaterThan(1024);
  expect(encoded.headers['content-encoding']).toBe(encoding);
  for (const response of [plain, encoded]) {
    expect(response.statusCode).toBe(200);
    expect(response.headers['content-type']).toContain('application/json');
    expect(response.headers['cache-control']).toBe('no-store');
    expect(String(response.headers.vary).toLowerCase().split(/,\s*/).sort())
      .toEqual(['accept', 'accept-encoding', 'origin', 'trpc-accept']);
  }
  expect(Number(encoded.headers['content-length'])).toBe(encoded.rawPayload.length);
  const decode = encoding === 'br' ? promisify(brotliDecompress) : promisify(gunzip);
  expect(await decode(encoded.rawPayload)).toEqual(plain.rawPayload);
});

it('小查询、范围请求和包含完整配置的备份不压缩', async () => {
  const headers = { 'accept-encoding': 'br, gzip' };
  const small = await app.inject({ url: '/api/trpc/settings.workspace', headers });
  const range = await app.inject({ url: '/api/trpc/routes.list', headers: { ...headers, range: 'bytes=0-1023' } });
  const backup = await app.inject({ url: '/api/trpc/backup.export', method: 'POST', payload: {}, headers });
  expect(small.rawPayload.length).toBeLessThan(1024);
  expect(range.rawPayload.length).toBeGreaterThan(1024);
  expect(backup.rawPayload.length).toBeGreaterThan(1024);
  for (const response of [small, range, backup]) {
    expect(response.statusCode).toBe(200);
    expect(response.headers['content-encoding']).toBeUndefined();
    expect(response.json().result.data).toBeDefined();
  }
});
