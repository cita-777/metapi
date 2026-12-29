import { z } from 'zod';
import { oauthSessionIdSchema } from './oauthSession.js';
import { adminAccountSchemas, oauthQuotaSchema } from './adminAccountSchemas.js';

export const oauthOperations = {
  listOAuthProviders: { method: 'GET', path: '/api/oauth/providers' },
  startOAuthSession: { method: 'POST', path: '/api/oauth/providers/{provider}/sessions' },
  getOAuthSession: { method: 'GET', path: '/api/oauth/sessions/{sessionId}' },
  submitOAuthCallback: { method: 'POST', path: '/api/oauth/sessions/{sessionId}/callbacks' },
  listOAuthConnections: { method: 'GET', path: '/api/oauth/connections' },
  startOAuthRebind: { method: 'POST', path: '/api/oauth/connections/{accountId}/sessions' },
  deleteOAuthConnection: { method: 'DELETE', path: '/api/oauth/connections/{accountId}' },
} as const;

const id = z.int().positive();
const count = z.int().nonnegative();
const text = z.string().trim().min(1);
const proxy = { proxyUrl: text.nullish(), useSystemProxy: z.boolean().optional() };
const strategy = z.enum(['round_robin', 'stick_until_unavailable']);
const unit = z.strictObject({
  success: z.literal(true),
  routeUnit: z.strictObject({ id, siteId: id, provider: text, name: text, strategy, enabled: z.boolean(), memberCount: count }),
});
const unitUpdate = z.strictObject({ routeUnitId: id, name: text.optional(), strategy: strategy.optional() });
const native = z.record(z.string(), z.unknown());
export const oauthCommands = {
  prepareIdentity: {
    input: z.strictObject({
      provider: text, projectId: text.optional(), ...proxy,
      identityChange: z.strictObject({ accountId: id, siteId: id, expectedRevision: id }),
    }),
    output: adminAccountSchemas.startOAuthSession.response,
  },
  confirmIdentity: {
    input: z.strictObject({ sessionId: oauthSessionIdSchema }),
    output: z.strictObject({ committed: z.literal(true), resourceId: id, revision: id }),
  },
  updateProxy: {
    input: z.strictObject({ accountId: id, expectedIdentityRevision: id, ...proxy })
      .refine(input => input.proxyUrl !== undefined || input.useSystemProxy !== undefined),
    output: z.strictObject({
      accountId: id, hasProxy: z.boolean(), useSystemProxy: z.boolean(),
      modelRefresh: z.strictObject({ status: z.enum(['success', 'failed', 'skipped']) }),
    }),
  },
  refreshQuota: {
    input: z.strictObject({ accountIds: z.array(id).min(1).max(100) }),
    output: z.strictObject({
      success: z.boolean(), refreshed: count, failed: count,
      items: z.array(z.strictObject({ accountId: id, success: z.boolean(), quota: oauthQuotaSchema.optional(), error: text.optional() })),
    }),
  },
  import: {
    input: z.union([z.strictObject({ data: native, ...proxy }), z.strictObject({ items: z.array(native).min(1).max(100), ...proxy })]),
    output: z.strictObject({
      success: z.boolean(), imported: count, skipped: count, failed: count,
      items: z.array(z.strictObject({
        name: text, provider: text.optional(), accountId: id.optional(), status: z.enum(['imported', 'failed', 'skipped']), message: text.optional(),
      })),
    }),
  },
  createUnit: { input: z.strictObject({ accountIds: z.array(id).min(2), name: text, strategy }), output: unit },
  updateUnit: {
    input: unitUpdate.refine(input => input.name !== undefined || input.strategy !== undefined), output: unit,
  },
  deleteUnit: { input: z.strictObject({ routeUnitId: id }), output: z.strictObject({ success: z.literal(true) }) },
};
