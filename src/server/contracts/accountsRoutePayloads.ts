import { z } from 'zod';
import { createPayloadParser } from './payloadParser.js';
import { batchActionPayloadSchema, modelsPayloadSchema } from './sharedPayloadSchemas.js';

const accountCredentialModeSchema = z.enum(['auto', 'session', 'apikey']);

const accountListQuerySchema = z.object({
  includeOauth: z.string().trim().pipe(z.stringbool({
    truthy: ['1', 'true', 'yes', 'on'],
    falsy: ['0', 'false', 'no', 'off'],
  })).optional(),
  refresh: z.string().optional(),
  view: z.string().optional(),
});

const accountCreatePayloadSchema = z.object({
  siteId: z.number().int().positive(),
  username: z.string().optional(),
  displayName: z.string().trim().max(120).optional(),
  note: z.string().max(2000).optional(),
  isPinned: z.boolean().optional(),
  sortOrder: z.number().int().min(0).optional(),
  unitCost: z.number().min(0).nullable().optional(),
  accessToken: z.string().optional(),
  accessTokens: z.array(z.string()).optional(),
  apiToken: z.string().optional(),
  platformUserId: z.number().int().positive().optional(),
  checkinEnabled: z.boolean().optional(),
  status: z.enum(['active', 'disabled']).optional(),
  credentialMode: accountCredentialModeSchema.optional(),
  refreshToken: z.string().optional(),
  tokenExpiresAt: z.union([z.number(), z.string()]).optional(),
  skipModelFetch: z.boolean().optional(),
  proxyUrl: z.string().nullable().optional(),
}).passthrough();

const accountUpdatePayloadSchema = z.object({
  expectedIdentityRevision: z.number().int().positive().optional(),
  username: z.string().optional(),
  displayName: z.string().trim().max(120).optional(),
  note: z.string().max(2000).optional(),
  accessToken: z.string().optional(),
  apiToken: z.union([z.string(), z.null()]).optional(),
  status: z.string().optional(),
  checkinEnabled: z.boolean().optional(),
  unitCost: z.union([z.number(), z.null()]).optional(),
  extraConfig: z.union([z.string(), z.record(z.string(), z.unknown()), z.null()]).optional(),
  refreshToken: z.union([z.string(), z.null()]).optional(),
  tokenExpiresAt: z.union([z.number(), z.string(), z.null()]).optional(),
  isPinned: z.boolean().optional(),
  sortOrder: z.number().int().min(0).optional(),
  proxyUrl: z.union([z.string(), z.null()]).optional(),
}).passthrough();

const accountRebindSessionPayloadSchema = z.object({
  expectedIdentityRevision: z.number().int().positive().optional(),
  accessToken: z.string().optional(),
  platformUserId: z.number().int().positive().optional(),
  refreshToken: z.string().optional(),
  tokenExpiresAt: z.union([z.number(), z.string()]).optional(),
}).passthrough();

const accountHealthRefreshPayloadSchema = z.object({
  accountId: z.number().int().positive().optional(),
  wait: z.boolean().optional(),
}).passthrough();

const accountLoginPayloadSchema = z.object({
  accountId: z.number().int().positive().optional(),
  siteId: z.number().int().positive(),
  username: z.string(),
  password: z.string(),
  status: z.enum(['active', 'disabled']).optional(),
  checkinEnabled: z.boolean().optional(),
  displayName: z.string().trim().max(120).optional(),
  note: z.string().max(2000).optional(),
  isPinned: z.boolean().optional(),
  sortOrder: z.number().int().min(0).optional(),
  unitCost: z.number().min(0).nullable().optional(),
  proxyUrl: z.string().nullable().optional(),
}).passthrough();

const accountVerifyTokenPayloadSchema = z.object({
  siteId: z.number().int().positive(),
  /** 给已有连接换凭据时填写；没有提供 proxyUrl 就沿用这个连接保存的代理。 */
  accountId: z.number().int().positive().optional(),
  accessToken: z.string().optional(),
  platformUserId: z.number().int().positive().optional(),
  credentialMode: accountCredentialModeSchema.optional(),
  proxyUrl: z.string().nullable().optional(),
}).passthrough();

export type AccountBatchPayload = z.output<typeof batchActionPayloadSchema>;
export type AccountCreatePayload = z.output<typeof accountCreatePayloadSchema>;
export type AccountHealthRefreshPayload = z.output<typeof accountHealthRefreshPayloadSchema>;
export type AccountLoginPayload = z.output<typeof accountLoginPayloadSchema>;
export type AccountManualModelsPayload = z.output<typeof modelsPayloadSchema>;
export type AccountRebindSessionPayload = z.output<typeof accountRebindSessionPayloadSchema>;
export type AccountUpdatePayload = z.output<typeof accountUpdatePayloadSchema>;
export type AccountVerifyTokenPayload = z.output<typeof accountVerifyTokenPayloadSchema>;

function formatAccountsPayloadError(error: z.ZodError): string {
  const [firstPath] = error.issues[0].path;
  if (firstPath === 'siteId') {
    return 'Invalid siteId. Expected positive number.';
  }
  if (firstPath === 'accessToken') {
    return 'Invalid accessToken. Expected string.';
  }
  if (firstPath === 'username') {
    return 'Invalid username. Expected string.';
  }
  if (firstPath === 'password') {
    return 'Invalid password. Expected string.';
  }
  if (firstPath === 'apiToken') {
    return 'Invalid apiToken. Expected string or null.';
  }
  if (firstPath === 'accessTokens') {
    return 'Invalid accessTokens. Expected string[].';
  }
  if (firstPath === 'checkinEnabled') {
    return 'Invalid checkinEnabled. Expected boolean.';
  }
  if (firstPath === 'unitCost') {
    return 'Invalid unitCost. Expected number or null.';
  }
  if (firstPath === 'credentialMode') {
    return 'Invalid credentialMode. Expected auto/session/apikey.';
  }
  if (firstPath === 'skipModelFetch') {
    return 'Invalid skipModelFetch. Expected boolean.';
  }
  if (firstPath === 'isPinned') {
    return 'Invalid isPinned. Expected boolean.';
  }
  if (firstPath === 'sortOrder') {
    return 'Invalid sortOrder. Expected non-negative integer.';
  }
  if (firstPath === 'proxyUrl') {
    return 'Invalid proxyUrl. Expected string or null.';
  }
  if (firstPath === 'ids') {
    return 'Invalid ids. Expected number[].';
  }
  if (firstPath === 'action') {
    return 'Invalid action. Expected string.';
  }
  if (firstPath === 'platformUserId') {
    return 'Invalid platformUserId. Expected positive number.';
  }
  if (firstPath === 'refreshToken') {
    return 'Invalid refreshToken. Expected string or null.';
  }
  if (firstPath === 'tokenExpiresAt') {
    return 'Invalid tokenExpiresAt. Expected number, string, or null.';
  }
  if (firstPath === 'accountId') {
    return '账号 ID 无效';
  }
  if (firstPath === 'wait') {
    return 'Invalid wait. Expected boolean.';
  }
  if (firstPath === 'models') {
    return 'Invalid models. Expected string[].';
  }
  return 'Invalid account payload.';
}

const parserOptions = { formatError: formatAccountsPayloadError };

export const parseAccountListQuery = createPayloadParser(accountListQuerySchema, {
  formatError: (error) => `Invalid ${String(error.issues[0]?.path[0] ?? 'account query')}`,
});
export const parseAccountCreatePayload = createPayloadParser(accountCreatePayloadSchema, parserOptions);
export const parseAccountUpdatePayload = createPayloadParser(accountUpdatePayloadSchema, parserOptions);
export const parseAccountBatchPayload = createPayloadParser(batchActionPayloadSchema, parserOptions);
export const parseAccountRebindSessionPayload = createPayloadParser(accountRebindSessionPayloadSchema, parserOptions);
export const parseAccountHealthRefreshPayload = createPayloadParser(accountHealthRefreshPayloadSchema, parserOptions);
export const parseAccountLoginPayload = createPayloadParser(accountLoginPayloadSchema, parserOptions);
export const parseAccountVerifyTokenPayload = createPayloadParser(accountVerifyTokenPayloadSchema, parserOptions);
export const parseAccountManualModelsPayload = createPayloadParser(modelsPayloadSchema, parserOptions);
