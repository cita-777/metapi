import { migrateTestDb } from '../test-fixtures/tempDb.js';
import Fastify, { type FastifyInstance } from 'fastify';
import { afterAll, beforeAll, expect, it } from 'vitest';

let app: FastifyInstance;
let database: typeof import('../db/index.js');
const ids: number[] = [];
beforeAll(async () => {
  database = await migrateTestDb();
  const auth = await import('../middleware/auth.js');
  const { config } = await import('../config.js');
  config.authToken = 'files-admin';
  config.notifyEnabled = false;
  for (const name of ['owner', 'other'])
    ids.push(
      (
        await database.db
          .insert(database.schema.downstreamApiKeys)
          .values({ name, key: `files-${name}` })
          .returning()
          .get()
      ).id,
    );
  app = Fastify();
  await app.register(async (api) => {
    api.addHook('onRequest', auth.authMiddleware);
    await api.register((await import('../trpc/index.js')).registerAdminRpc);
  });
  await app.register(async (proxy) => {
    proxy.addHook('onRequest', auth.proxyAuthMiddleware);
    await proxy.register((await import('./surfaces/filesSurface.js')).filesProxyRoute);
  });
  const address = await app.listen({ port: 0, host: '127.0.0.1' });
  config.port = Number(new URL(address).port);
});
afterAll(async () => {
  await app?.close();
});

it('uploads and downloads binary content under the selected key and denies a different key', async () => {
  const content = Buffer.from([0, 255, 10, 13, 128, 42]);
  const uploaded = await app.inject({
    method: 'POST',
    url: '/api/trpc/playground.run',
    headers: { authorization: 'Bearer files-admin' },
    payload: {
      method: 'POST',
      path: '/v1/files',
      requestKind: 'multipart',
      downstreamKeyId: ids[0],
      multipartFields: { purpose: 'assistants' },
      multipartFiles: [
        {
          field: 'file',
          name: 'document.pdf',
          mimeType: 'application/pdf',
          dataUrl: `data:application/pdf;base64,${content.toString('base64')}`,
        },
      ],
    },
  });
  expect(uploaded.statusCode, uploaded.body).toBe(200);
  const fileId = uploaded.json().result.data.result.id;
  expect(fileId).toBeTruthy();
  const download = (keyId: number) =>
    app.inject({
      method: 'POST',
      url: '/api/trpc/playground.run',
      headers: { authorization: 'Bearer files-admin' },
      payload: {
        method: 'GET',
        path: `/v1/files/${fileId}/content`,
        requestKind: 'empty',
        downstreamKeyId: keyId,
      },
    });
  const result = await download(ids[0]);
  expect(result.statusCode, result.body).toBe(200);
  expect(result.json().result.data.result).toMatchObject({
    mimeType: 'application/pdf',
    data: `data:application/pdf;base64,${content.toString('base64')}`,
  });
  expect((await download(ids[1])).statusCode).toBe(404);
});
