import { z } from 'zod';

const id = z.int().positive();
const ids = z.array(id).min(1).max(500);
const owner = { accountId: id, expectedIdentityRevision: id };
const target = { ...owner, id, expectedRevision: id };
const text = z.string().trim().min(1);

export const accountTokenListSchema = z.strictObject({ accountId: id.optional() });
export const tokenOwnerSchema = z.strictObject(owner);
export const accountTokenTargetSchema = z.strictObject(target);
export const accountTokenReassignSchema = z.strictObject({
  id, expectedRevision: id, accountId: id, targetIdentityRevision: id, operationKey: z.uuid(), token: text,
});
const tokenOptions = {
  ...owner, name: text.optional(), group: text.optional(),
  enabled: z.boolean().optional(), isDefault: z.boolean().optional(),
  modelAllowlist: z.array(text.max(256)).max(1000).nullable().optional(),
};
const validDefault = (input: { isDefault?: boolean; enabled?: boolean }) => !input.isDefault || input.enabled !== false;
export const accountTokenSaveSchema = z.strictObject({ ...tokenOptions, token: text }).refine(validDefault);
export const upstreamTokenCreateSchema = z.strictObject({
  ...tokenOptions, creationId: z.uuid().toLowerCase().optional(), limitUsd: z.number().positive().optional(),
  unlimitedQuota: z.boolean().optional(), remainQuota: id.optional(), expiredTime: id.optional(),
  allowIps: text.optional(), modelLimitsEnabled: z.boolean().optional(), modelLimits: text.optional(),
}).refine(validDefault).refine((input) => input.unlimitedQuota !== false || input.remainQuota !== undefined);

export const accountTokenBatchSchema = z.strictObject({
  targets: z.array(accountTokenTargetSchema).min(1).max(500), action: z.enum(['enable', 'disable', 'delete']),
}).refine(({ targets }) => {
  const seen = new Map<number, AccountTokenTarget>();
  for (const item of targets) {
    const prior = seen.get(item.id);
    if (prior && (prior.expectedRevision !== item.expectedRevision || prior.accountId !== item.accountId
      || prior.expectedIdentityRevision !== item.expectedIdentityRevision)) return false;
    seen.set(item.id, item);
  }
  return true;
});
export const downstreamKeyTargetSchema = z.strictObject({ id });
export const downstreamKeyBatchSchema = z.discriminatedUnion('action', [
  z.strictObject({ ids, action: z.enum(['enable', 'disable', 'delete', 'resetUsage']) }),
  z.strictObject({
    ids, action: z.literal('updateMetadata'),
    groupOperation: z.enum(['keep', 'set', 'clear']).optional(),
    groupName: text.max(64).optional(),
    tagOperation: z.enum(['keep', 'append']).optional(),
    tags: z.array(text.max(32)).min(1).max(20).optional(),
  }).refine((input) => (input.groupOperation === 'set') === (input.groupName !== undefined)
    && (input.tagOperation === 'append') === (input.tags !== undefined)
    && (input.groupOperation === 'set' || input.groupOperation === 'clear' || input.tagOperation === 'append')),
]);

const nullableText = z.string().nullable();
const masked = z.string().includes('***');
export const maskedAccountTokenSchema = z.strictObject({
  id, accountId: id, revision: id, accountIdentityRevision: id,
  identityStatus: z.string(), name: z.string(), tokenGroup: nullableText,
  source: nullableText, modelAllowlist: z.array(z.string()).nullable(),
  enabled: z.boolean(), isDefault: z.boolean(), tokenMasked: masked,
  valueStatus: z.enum(['ready', 'masked_pending']), createdAt: nullableText, updatedAt: nullableText,
  account: z.strictObject({ id, username: nullableText, status: nullableText, identityRevision: id }),
  site: z.strictObject({ id, name: z.string(), platform: z.string() }),
});
const reference = { siteId: id, accountId: id };
export const maskedDownstreamKeySchema = z.strictObject({
  id, name: z.string(), keyMasked: masked, description: nullableText, groupName: nullableText,
  tags: z.array(z.string()), enabled: z.boolean(), expiresAt: nullableText, maxCost: z.number().nullable(),
  usedCost: z.number(), maxRequests: z.int().nullable(), usedRequests: z.int(),
  supportedModels: z.array(z.string()), allowedRouteIds: z.array(id),
  siteWeightMultipliers: z.record(z.string(), z.number()), excludedSiteIds: z.array(id),
  excludedCredentialRefs: z.array(z.discriminatedUnion('kind', [
    z.strictObject({ ...reference, kind: z.literal('account_token'), tokenId: id }),
    z.strictObject({ ...reference, kind: z.literal('default_api_key') }),
  ])),
  lastUsedAt: nullableText, createdAt: nullableText, updatedAt: nullableText,
});
export const keySecretSchema = z.strictObject({ id, value: z.string().min(1) });
export const keyBatchResultSchema = z.strictObject({
  outcomes: z.array(z.discriminatedUnion('status', [
    z.strictObject({ id, status: z.enum(['updated', 'unchanged', 'cancelled']) }),
    z.strictObject({ id, status: z.enum(['failed', 'unconfirmed']), code: text, message: text }),
  ])).min(1).max(500),
}).refine(({ outcomes }) => new Set(outcomes.map((item) => item.id)).size === outcomes.length);

/** 调用方先核对本次选择，不能把缺项、重复项或另一批的回执当作成功。 */
export function keyBatchResultForIds(requestIds: readonly number[]) {
  const expected = new Set(ids.parse(requestIds));
  return keyBatchResultSchema.refine(({ outcomes }) =>
    outcomes.length === expected.size && outcomes.every((item) => expected.has(item.id)));
}

export type AccountTokenTarget = z.infer<typeof accountTokenTargetSchema>;
export type TokenOwner = z.infer<typeof tokenOwnerSchema>;
export type KeyBatchResult = z.infer<typeof keyBatchResultSchema>;
export type KeyBatchOutcome = KeyBatchResult['outcomes'][number];
export type ManagementToken = z.infer<typeof maskedAccountTokenSchema>;
export type ManagementDownstreamKey = z.infer<typeof maskedDownstreamKeySchema>;

export const accountTokenEditSchema = z.strictObject({
  ...tokenOptions, ...target, token: text.optional(), group: text.nullable().optional(),
}).refine(validDefault).refine(input => Object.keys(input).some(field => !(field in target)));
export const tokenListResult = z.array(maskedAccountTokenSchema);
export const downstreamListResult = z.array(maskedDownstreamKeySchema);
export const committedToken = z.strictObject({ committed: z.literal(true), id, accountId: id });
export const tokenEditResult = committedToken.extend({ revision: id });
export const tokenReassignResult = z.strictObject({
  committed: z.literal(true), id, revision: id, disabledChannels: z.int().nonnegative(), coverage: z.literal('pending'),
});
export const tokenCoverage = z.strictObject({
  refresh: z.array(z.strictObject({ accountId: id, status: z.enum(['success', 'skipped', 'failed']) })),
  rebuild: z.enum(['success', 'failed']).nullable(),
});
export const tokenSaveResult = tokenEditResult.extend({ coverage: tokenCoverage });
export const upstreamCreateResult = z.discriminatedUnion('local', [
  committedToken.extend({ coverage: tokenCoverage, local: z.literal('saved'), synced: z.boolean().optional(), enabled: z.boolean().optional() }),
  z.strictObject({
    committed: z.literal(true), accountId: id, id: z.null(), local: z.literal('unconfirmed'), coverage: z.null(),
    synced: z.boolean().optional(), keyName: z.string().optional(), message: text.optional(),
  }),
]);
export const tokenGroups = z.array(text);
const count = z.int().nonnegative();
export const syncOutcome = z.discriminatedUnion('status', [
  z.strictObject({
    accountId: id, status: z.literal('synced'), created: count, updated: count, defaultTokenId: id.nullable(),
    maskedPending: count.optional(), pendingTokenIds: z.array(id).optional(), total: count.optional(), deferred: count.optional(),
  }),
  z.strictObject({ accountId: id, status: z.enum(['skipped', 'failed']), reason: text }),
  z.strictObject({ accountId: id, status: z.literal('cancelled') }),
]);
export const tokenSyncResult = z.strictObject({ results: z.array(syncOutcome), coverage: tokenCoverage });

const keyScope = {
  siteId: z.number().int().positive(),
  accountId: z.number().int().positive(),
  expectedIdentityRevision: z.number().int().positive(),
};
const keyTarget = { ...keyScope, ref: z.string().min(1).max(100) };
const keyChanges = z.union([
  z.strictObject({ disabled: z.boolean() }),
  z.strictObject({ limit: z.union([z.literal(0), z.number().min(0.000001).lt(1_000_000)]).nullable() }),
]);

export const openRouterCommand = z.discriminatedUnion('action', [
  z.strictObject({ ...keyScope, action: z.literal('list') }),
  z.strictObject({ ...keyTarget, action: z.literal('update'), changes: keyChanges }),
  z.strictObject({ ...keyTarget, action: z.literal('delete'), confirm: z.literal(true) }),
  z.strictObject({ ...keyTarget, action: z.literal('use'), token: z.string().trim().min(1) }),
]);
const openRouterKey = z.strictObject({
  ref: text, name: z.string(), label: z.string(), disabled: z.boolean(), expired: z.boolean(),
  expiresAt: nullableText, limit: z.number().nullable(), reset: nullableText, usage: z.number(),
  remaining: z.number().nullable(), currentManagement: z.boolean(), local: z.enum(['enabled', 'disabled']).nullable(),
});
export const openRouterResult = z.union([
  z.strictObject({ items: z.array(openRouterKey), localChanged: z.boolean() }),
  z.strictObject({ item: openRouterKey.nullable(), missing: z.boolean().optional(), localChanged: z.boolean(), warning: text.optional() }),
]);
export type OpenRouterKey = z.infer<typeof openRouterKey>;
export type OpenRouterKeyScope = TokenOwner & { siteId: number };
type Action<T> = T extends OpenRouterKeyScope ? Omit<T, keyof OpenRouterKeyScope> : never;
export type OpenRouterKeyAction = Action<z.infer<typeof openRouterCommand>>;
export type OpenRouterKeyResult = z.infer<typeof openRouterResult>;

const policy = maskedDownstreamKeySchema.pick({
  description: true, enabled: true, expiresAt: true, supportedModels: true,
  allowedRouteIds: true, excludedSiteIds: true, excludedCredentialRefs: true,
}).extend({
  groupName: text.max(64).nullable(), tags: z.array(text.max(32)).max(20),
  siteWeightMultipliers: z.record(z.string().regex(/^[1-9]\d*$/).refine(value => Number.isSafeInteger(Number(value))), z.number().positive()),
  maxCost: z.number().nonnegative().nullable(), maxRequests: count.nullable(),
}).partial();
export const downstreamCreate = policy.extend({ name: text, key: text.startsWith('sk-').min(6) });
export const downstreamEdit = z.strictObject({
  id, patch: downstreamCreate.partial().refine(value => Object.keys(value).length > 0),
});
const range = z.enum(['24h', '7d', 'all']);
export const keySummaryInput = z.strictObject({ range });
export const keyTrendInput = z.strictObject({ id, range, timeZone: text.optional() });
const usage = z.strictObject({
  totalRequests: count, successRequests: count, failedRequests: count, successRate: z.number().nullable(),
  totalTokens: count, totalCost: z.number(), unknownTokensRequests: count, unknownCostRequests: count,
});
const consistent = (row: z.infer<typeof usage>) => row.successRequests + row.failedRequests === row.totalRequests
  && row.unknownTokensRequests <= row.totalRequests && row.unknownCostRequests <= row.totalRequests;
export const keySummaryResult = z.strictObject({
  range, items: z.array(z.strictObject({ id, rangeUsage: usage.extend({ usageUnavailable: z.boolean() }).refine(consistent) })),
});
export const keyTrendResult = z.strictObject({
  id, range, timeZone: text, bucketSeconds: id, usageUnavailable: z.boolean(),
  buckets: z.array(usage.extend({ startUtc: nullableText }).refine(consistent)),
});
export const singleTokenSyncResult = z.strictObject({ result: syncOutcome, coverage: tokenCoverage.nullable() });
