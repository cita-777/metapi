import { z } from 'zod';
import { createPayloadParser } from './payloadParser.js';
import { batchActionPayloadSchema } from './sharedPayloadSchemas.js';

const accountTokenCreatePayloadSchema = z.object({
  accountId: z.number().int().positive(),
  name: z.string().optional(),
  modelAllowlist: z.array(z.string().trim().min(1).max(256)).max(1000).nullable().optional(),
  token: z.string().optional(),
  enabled: z.boolean().optional(),
  isDefault: z.boolean().optional(),
  source: z.string().optional(),
  group: z.string().optional(),
  unlimitedQuota: z.boolean().optional(),
  remainQuota: z.union([z.number(), z.string()]).optional(),
  expiredTime: z.union([z.number(), z.string()]).optional(),
  allowIps: z.string().optional(),
  modelLimitsEnabled: z.boolean().optional(),
  modelLimits: z.string().optional(),
}).passthrough();

const accountTokenUpdatePayloadSchema = z.object({
  accountId: z.number().int().positive().optional(),
  expectedRevision: z.number().int().positive().optional(),
  name: z.string().optional(),
  modelAllowlist: z.array(z.string().trim().min(1).max(256)).max(1000).nullable().optional(),
  token: z.string().optional(),
  group: z.string().optional(),
  enabled: z.boolean().optional(),
  isDefault: z.boolean().optional(),
  source: z.string().optional(),
}).passthrough();

const accountTokenSyncAllPayloadSchema = z.object({
  wait: z.boolean().optional(),
}).passthrough();

export type AccountTokenBatchPayload = z.output<typeof batchActionPayloadSchema>;
export type AccountTokenCreatePayload = z.output<typeof accountTokenCreatePayloadSchema>;
export type AccountTokenSyncAllPayload = z.output<typeof accountTokenSyncAllPayloadSchema>;
export type AccountTokenUpdatePayload = z.output<typeof accountTokenUpdatePayloadSchema>;

function formatAccountTokenPayloadError(error: z.ZodError): string {
  const [firstPath] = error.issues[0].path;
  if (firstPath === 'accountId') {
    return 'Invalid accountId. Expected positive number.';
  }
  if (firstPath === 'token') {
    return 'Invalid token. Expected string.';
  }
  if (firstPath === 'name') {
    return 'Invalid name. Expected string.';
  }
  if (firstPath === 'enabled') {
    return 'Invalid enabled. Expected boolean.';
  }
  if (firstPath === 'isDefault') {
    return 'Invalid isDefault. Expected boolean.';
  }
  if (firstPath === 'source') {
    return 'Invalid source. Expected string.';
  }
  if (firstPath === 'group') {
    return 'Invalid group. Expected string.';
  }
  if (firstPath === 'unlimitedQuota') {
    return 'Invalid unlimitedQuota. Expected boolean.';
  }
  if (firstPath === 'modelLimitsEnabled') {
    return 'Invalid modelLimitsEnabled. Expected boolean.';
  }
  if (firstPath === 'ids') {
    return 'Invalid ids. Expected number[].';
  }
  if (firstPath === 'action') {
    return 'Invalid action. Expected string.';
  }
  if (firstPath === 'wait') {
    return 'Invalid wait. Expected boolean.';
  }
  return 'Invalid account token payload.';
}

const parserOptions = { formatError: formatAccountTokenPayloadError };

export const parseAccountTokenCreatePayload = createPayloadParser(accountTokenCreatePayloadSchema, parserOptions);
export const parseAccountTokenBatchPayload = createPayloadParser(batchActionPayloadSchema, parserOptions);
export const parseAccountTokenUpdatePayload = createPayloadParser(accountTokenUpdatePayloadSchema, parserOptions);
export const parseAccountTokenSyncAllPayload = createPayloadParser(accountTokenSyncAllPayloadSchema, parserOptions);
