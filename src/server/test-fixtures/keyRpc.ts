import { eq } from 'drizzle-orm';
import type { FastifyInstance } from 'fastify';
import { tokenSyncResult } from '../../shared/keyAdminContracts.js';

export async function keyRpc(app: FastifyInstance, procedure: string, input?: object) {
  const { config } = await import('../config.js');
  const query = /\.(list|groups|summary|trend)$/.test(procedure);
  const suffix = query && input ? '?input=' + encodeURIComponent(JSON.stringify(input)) : '';
  const response = await app.inject({
    method: query ? 'GET' : 'POST',
    url: '/api/trpc/' + procedure + suffix,
    headers: { authorization: 'Bearer ' + config.authToken },
    payload: query ? undefined : input,
  });
  const envelope = response.json();
  return {
    statusCode: response.statusCode, body: response.body, headers: response.headers,
    json: () => envelope.result?.data ?? envelope.error,
  };
}

export async function tokenTarget(id: number) {
  const { db, schema } = await import('../db/index.js');
  const token = schema.accountTokens;
  const row = typeof id === 'number' && await db.select({
    accountId: token.accountId, expectedRevision: token.revision,
    expectedIdentityRevision: schema.accounts.identityRevision,
  }).from(token).innerJoin(schema.accounts, eq(token.accountId, schema.accounts.id)).where(eq(token.id, id)).get();
  return { id, ...(row || { accountId: 1, expectedRevision: 1, expectedIdentityRevision: 1 }) };
}

export async function editToken(app: FastifyInstance, id: number, patch: object) {
  return keyRpc(app, 'accountTokens.edit', { ...await tokenTarget(id), ...patch });
}

export async function tokenBatch(app: FastifyInstance, ids: number[], action: string) {
  return keyRpc(app, 'accountTokens.batch', { targets: await Promise.all(ids.map(tokenTarget)), action });
}

export async function syncResult(taskId: string) {
  const { waitForBackgroundTaskCompletion } = await import('../services/backgroundTaskService.js');
  return tokenSyncResult.parse((await waitForBackgroundTaskCompletion(taskId))?.result);
}
