import { z } from 'zod';
import { batchIdsSchema } from './batchWrite.js';
import { accountInitializationSchema } from './adminAccountSchemas.js';

export const accountOperations = {
  listAccounts: { method: 'GET', path: '/api/accounts' },
  verifyAccount: { method: 'POST', path: '/api/account-verifications' },
  createAccount: { method: 'POST', path: '/api/accounts' },
  replaceAccountSession: { method: 'PUT', path: '/api/accounts/{id}/session' },
} as const;

const id = z.int().positive();
const count = z.int().nonnegative();
const text = z.string().trim().min(1);
const proxyUrl = z.string().nullable().optional();
const settings = {
  displayName: z.string().trim().max(120).optional(), note: z.string().max(2000).optional(),
  status: z.enum(['active', 'disabled']).optional(), checkinEnabled: z.boolean().optional(),
  isPinned: z.boolean().optional(), sortOrder: count.optional(), unitCost: z.number().nonnegative().nullish(), proxyUrl,
};
export const balanceConversionsSchema = z.array(z.strictObject({
  id, identityRevision: id,
  conversion: z.strictObject({ cny: z.number(), usd: z.number().optional(), cnyPerUsd: z.number().positive() }),
}));
export const balanceSnapshotSchema = z.strictObject({ generatedAt: text });
export const accountIdSchema = z.strictObject({ id });
export const accountLoginSchema = z.strictObject({
  ...settings, siteId: id, accountId: id.optional(), expectedIdentityRevision: id.optional(), username: text, password: z.string().min(1),
}).refine(input => (input.accountId === undefined) === (input.expectedIdentityRevision === undefined));
export const accountEditSchema = z.strictObject({
  id, ...settings, expectedIdentityRevision: id, username: z.string().optional(),
  accessToken: text.optional(), apiToken: text.nullish(), refreshToken: text.nullish(), tokenExpiresAt: id.nullish(),
});
export const accountBatchSchema = z.strictObject({
  ids: batchIdsSchema, action: z.enum(['enable', 'disable', 'delete', 'refreshBalance']),
});
export const accountIdentitySchema = z.strictObject({
  siteId: id, credentialMode: z.enum(['session', 'apikey']), accessToken: text,
  platformUserId: id.optional(), proxyUrl, expectedRevision: id, operationKey: z.uuid(),
});
export const accountCoverageSchema = z.strictObject({ id, expectedRevision: id });
export const identityResultSchema = z.strictObject({
  committed: z.literal(true), resourceId: id, revision: id, quarantinedTokens: count,
  disabledChannels: count, detachedOAuthUnits: count, coverage: z.literal('pending'),
});
const discovery = z.strictObject({
  accountId: id, status: z.enum(['success', 'failed', 'skipped']), modelCount: count.optional(), errorMessage: text.optional(),
});
const coverageRefresh = z.strictObject({ refresh: z.array(discovery), rebuild: z.null() });
export const coverageResultSchema = z.strictObject({ success: z.boolean(), result: discovery, message: text.optional() });
export const editResultSchema = z.strictObject({ id, identityRevision: id, coverageRefresh: coverageRefresh.optional() });
export const loginResultSchema = z.discriminatedUnion('success', [
  z.strictObject({
    success: z.literal(true), accountId: id, identityRevision: id, tokenCount: count,
    reusedAccount: z.boolean(), initialization: accountInitializationSchema, coverageRefresh: coverageRefresh.optional(),
  }),
  z.strictObject({ success: z.literal(false), shieldBlocked: z.boolean(), message: text }),
]);
export const healthRequestSchema = z.strictObject({ accountId: id.optional(), wait: z.boolean().optional() });
export const healthResultSchema = z.union([
  z.strictObject({ taskId: text, reused: z.boolean() }),
  z.strictObject({
    summary: z.strictObject({
      total: count, healthy: count, unhealthy: count, degraded: count, disabled: count,
      unknown: count, success: count, failed: count, skipped: count,
    }),
    results: z.array(z.strictObject({
      accountId: id, username: z.string().nullable(), siteName: text, status: z.enum(['success', 'failed', 'skipped']),
      state: z.enum(['healthy', 'unhealthy', 'degraded', 'disabled', 'unknown']), reason: text.optional(), message: z.string(),
    })),
  }),
]);
export const balanceResultSchema = z.strictObject({ id, skipped: z.boolean(), reason: text.optional(), message: text.optional(),
  balanceUsd: z.number().nullable(), usedUsd: z.number().nullable(), quotaUsd: z.number().nullable() });
export const manualModelsSchema = z.strictObject({ id, models: z.array(text).min(1) });
export const accountModelsSchema = z.strictObject({
  siteId: id, siteName: text, models: z.array(z.strictObject({
    name: text, latencyMs: z.number().nullable(), disabled: z.boolean(), isManual: z.boolean(),
  })), totalCount: count, disabledCount: count,
});
