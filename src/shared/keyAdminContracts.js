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
const validDefault = (input) => !input.isDefault || input.enabled !== false;
export const accountTokenSaveSchema = z.strictObject({ ...tokenOptions, token: text }).refine(validDefault);
export const upstreamTokenCreateSchema = z.strictObject({
  ...tokenOptions, creationId: z.uuid().toLowerCase().optional(), limitUsd: z.number().positive().optional(),
  unlimitedQuota: z.boolean().optional(), remainQuota: id.optional(), expiredTime: id.optional(),
  allowIps: text.optional(), modelLimitsEnabled: z.boolean().optional(), modelLimits: text.optional(),
}).refine(validDefault).refine((input) => input.unlimitedQuota !== false || input.remainQuota !== undefined);

export const accountTokenBatchSchema = z.strictObject({
  ids, action: z.enum(['enable', 'disable', 'delete']),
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
export function keyBatchResultForIds(requestIds) {
  const expected = new Set(ids.parse(requestIds));
  return keyBatchResultSchema.refine(({ outcomes }) =>
    outcomes.length === expected.size && outcomes.every((item) => expected.has(item.id)));
}
