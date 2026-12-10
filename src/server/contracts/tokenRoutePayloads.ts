import { z } from 'zod';
import { normalizeRouteRoutingStrategy } from '../services/routeRoutingStrategy.js';
import { createPayloadParser } from './payloadParser.js';
import { batchActionPayloadSchema } from './sharedPayloadSchemas.js';

const routeChannelCreatePayloadSchema = z.object({
  accountId: z.number().int().positive(),
  tokenId: z.union([z.number().int().positive(), z.null()]).optional(),
  sourceModel: z.string().optional(),
  priority: z.number().int().nonnegative().optional(),
  sortOrder: z.number().int().nonnegative().optional(),
  weight: z.number().finite().nonnegative().optional(),
  enabled: z.boolean().optional(),
}).passthrough();

const routeChannelBatchCreatePayloadSchema = z.object({
  channels: z.array(z.object({
    accountId: z.number().int().positive(),
    tokenId: z.union([z.number().int().positive(), z.null()]).optional(),
    sourceModel: z.string().optional(),
  }).passthrough()).min(1),
}).passthrough();

const routeChannelUpdatePayloadSchema = z.object({
  tokenId: z.union([z.number().int().positive(), z.null()]).optional(),
  sourceModel: z.union([z.string(), z.null()]).optional(),
  priority: z.number().int().nonnegative().optional(),
  sortOrder: z.number().int().nonnegative().optional(),
  weight: z.number().finite().nonnegative().optional(),
  enabled: z.boolean().optional(),
}).passthrough();

const tokenRoutePayloadSchema = z.object({
  routeMode: z.string().optional(),
  modelPattern: z.string().optional(),
  displayName: z.union([z.string(), z.null()]).optional(),
  displayIcon: z.union([z.string(), z.null()]).optional(),
  modelMapping: z.union([z.string(), z.null()]).optional(),
  routingStrategy: z.string().optional(),
  routingPreset: z.enum(['balanced', 'stable', 'cost']).optional(),
  enabled: z.boolean().optional(),
  sourceRouteIds: z.array(z.number().int().positive()).optional(),
}).passthrough().transform((body) => (
  body.routingStrategy !== undefined && body.routingPreset === undefined
    ? { ...body, routingStrategy: normalizeRouteRoutingStrategy(body.routingStrategy) }
    : body
));

const routeRebuildPayloadSchema = z.object({
  refreshModels: z.boolean().optional(),
  wait: z.boolean().optional(),
}).passthrough();

export type RouteChannelBatchCreatePayload = z.output<typeof routeChannelBatchCreatePayloadSchema>;
export type RouteChannelCreatePayload = z.output<typeof routeChannelCreatePayloadSchema>;
export type RouteChannelUpdatePayload = z.output<typeof routeChannelUpdatePayloadSchema>;
export type RouteRebuildPayload = z.output<typeof routeRebuildPayloadSchema>;
export type TokenRouteBatchPayload = z.output<typeof batchActionPayloadSchema>;
export type TokenRouteCreatePayload = z.output<typeof tokenRoutePayloadSchema>;
export type TokenRouteUpdatePayload = z.output<typeof tokenRoutePayloadSchema>;

function formatTokenRoutePayloadError(error: z.ZodError): string {
  const firstIssue = error.issues[0];
  const [firstPath, , thirdPath] = firstIssue?.path ?? [];
  if (!firstPath) {
    return '请求体必须是对象';
  }
  if (firstPath === 'routeMode') {
    return 'Invalid routeMode. Expected string.';
  }
  if (firstPath === 'modelPattern') {
    return 'Invalid modelPattern. Expected string.';
  }
  if (firstPath === 'displayName') {
    return 'Invalid displayName. Expected string or null.';
  }
  if (firstPath === 'displayIcon') {
    return 'Invalid displayIcon. Expected string or null.';
  }
  if (firstPath === 'modelMapping') {
    return 'Invalid modelMapping. Expected string or null.';
  }
  if (firstPath === 'routingPreset') return 'Invalid routingPreset. Expected balanced, stable or cost.';
  if (firstPath === 'routingStrategy') {
    return 'Invalid routingStrategy. Expected string.';
  }
  if (firstPath === 'enabled') {
    return 'Invalid enabled. Expected boolean.';
  }
  if (firstPath === 'sourceRouteIds') {
    return 'Invalid sourceRouteIds. Expected number[].';
  }
  if (firstPath === 'ids') {
    return 'Invalid ids. Expected number[].';
  }
  if (firstPath === 'action') {
    return 'Invalid action. Expected string.';
  }
  if (firstPath === 'accountId') {
    return 'Invalid accountId. Expected positive number.';
  }
  if (firstPath === 'tokenId') {
    return 'Invalid tokenId. Expected positive number or null.';
  }
  if (firstPath === 'sourceModel') {
    return 'Invalid sourceModel. Expected string or null.';
  }
  if (firstPath === 'priority') {
    return 'Invalid priority. Expected number.';
  }
  if (firstPath === 'weight') {
    return 'Invalid weight. Expected number.';
  }
  if (firstPath === 'refreshModels') {
    return 'Invalid refreshModels. Expected boolean.';
  }
  if (firstPath === 'wait') {
    return 'Invalid wait. Expected boolean.';
  }
  if (firstPath === 'channels' && thirdPath === 'accountId') {
    return 'Invalid channels[].accountId. Expected positive number.';
  }
  if (firstPath === 'channels' && thirdPath === 'tokenId') {
    return 'Invalid channels[].tokenId. Expected positive number or null.';
  }
  if (firstPath === 'channels' && thirdPath === 'sourceModel') {
    return 'Invalid channels[].sourceModel. Expected string.';
  }
  if (firstPath === 'channels') {
    return 'Invalid channels. Expected channel array.';
  }
  return 'Invalid token route payload.';
}

const parserOptions = { formatError: formatTokenRoutePayloadError };

export const parseTokenRouteCreatePayload = createPayloadParser(tokenRoutePayloadSchema, parserOptions);
export const parseTokenRouteUpdatePayload = createPayloadParser(tokenRoutePayloadSchema, parserOptions);
export const parseTokenRouteBatchPayload = createPayloadParser(batchActionPayloadSchema, parserOptions);
export const parseRouteChannelCreatePayload = createPayloadParser(routeChannelCreatePayloadSchema, parserOptions);
export const parseRouteChannelBatchCreatePayload = createPayloadParser(routeChannelBatchCreatePayloadSchema, parserOptions);
export const parseRouteChannelUpdatePayload = createPayloadParser(routeChannelUpdatePayloadSchema, parserOptions);
export const parseRouteRebuildPayload = createPayloadParser(routeRebuildPayloadSchema, parserOptions);
