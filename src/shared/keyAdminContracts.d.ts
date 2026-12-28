import type { z } from 'zod';

type Contract<T> = z.ZodType<T, T>;
export type TokenOwner = { accountId: number; expectedIdentityRevision: number };
export type AccountTokenTarget = TokenOwner & { id: number; expectedRevision: number };
export const accountTokenListSchema: Contract<{ accountId?: number }>;
export const tokenOwnerSchema: Contract<TokenOwner>;
export const accountTokenTargetSchema: Contract<AccountTokenTarget>;
export const accountTokenReassignSchema: Contract<{
  id: number; expectedRevision: number; accountId: number; targetIdentityRevision: number;
  operationKey: string; token: string;
}>;
type TokenOptions = TokenOwner & {
  name?: string; group?: string; enabled?: boolean; isDefault?: boolean;
  modelAllowlist?: string[] | null;
};
export const accountTokenSaveSchema: Contract<TokenOptions & { token: string }>;
export const upstreamTokenCreateSchema: Contract<TokenOptions & {
  creationId?: string; limitUsd?: number; unlimitedQuota?: boolean; remainQuota?: number; expiredTime?: number;
  allowIps?: string; modelLimitsEnabled?: boolean; modelLimits?: string;
}>;
export const accountTokenBatchSchema: Contract<{ ids: number[]; action: 'enable' | 'disable' | 'delete' }>;
export const downstreamKeyTargetSchema: Contract<{ id: number }>;
export const downstreamKeyBatchSchema: Contract<
  | { ids: number[]; action: 'enable' | 'disable' | 'delete' | 'resetUsage' }
  | { ids: number[]; action: 'updateMetadata'; groupOperation?: 'keep' | 'set' | 'clear';
      groupName?: string; tagOperation?: 'keep' | 'append'; tags?: string[] }
>;

export const maskedAccountTokenSchema: Contract<{
  id: number; accountId: number; revision: number; accountIdentityRevision: number;
  identityStatus: string; name: string; tokenGroup: string | null; source: string | null;
  modelAllowlist: string[] | null; enabled: boolean; isDefault: boolean; tokenMasked: string;
  valueStatus: 'ready' | 'masked_pending'; createdAt: string | null; updatedAt: string | null;
  account: { id: number; username: string | null; status: string | null; identityRevision: number };
  site: { id: number; name: string; platform: string };
}>;
export const maskedDownstreamKeySchema: Contract<{
  id: number; name: string; keyMasked: string; description: string | null; groupName: string | null;
  tags: string[]; enabled: boolean; expiresAt: string | null; maxCost: number | null;
  usedCost: number; maxRequests: number | null; usedRequests: number;
  supportedModels: string[]; allowedRouteIds: number[]; siteWeightMultipliers: Record<string, number>;
  excludedSiteIds: number[];
  excludedCredentialRefs: Array<
    | { kind: 'account_token'; siteId: number; accountId: number; tokenId: number }
    | { kind: 'default_api_key'; siteId: number; accountId: number }
  >;
  lastUsedAt: string | null; createdAt: string | null; updatedAt: string | null;
}>;
export const keySecretSchema: Contract<{ id: number; value: string }>;
export type KeyBatchOutcome =
  | { id: number; status: 'updated' | 'unchanged' | 'cancelled' }
  | { id: number; status: 'failed' | 'unconfirmed'; code: string; message: string };
export const keyBatchResultSchema: Contract<{ outcomes: KeyBatchOutcome[] }>;
export function keyBatchResultForIds(requestIds: readonly number[]): typeof keyBatchResultSchema;
