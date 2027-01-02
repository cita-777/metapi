import { z } from 'zod';
import { batchIdSchema as id, batchIdsSchema, batchResultSchema, BATCH_ID_LIMIT } from './batchWrite.js';
import { backgroundTaskWatchSchema } from './backgroundTaskEvents.js';
import { routingPresetSchema } from './routeDefaults.js';
import { conversationProtocols } from './tokenRouteContract.js';

const strategy = z.enum(['weighted', 'round_robin', 'stable_first']);
const mode = z.enum(['pattern', 'explicit_group']);
const count = z.int().nonnegative();
const text = z.string().nullable();
const weights = z.strictObject({
  baseWeightFactor: z.number(), valueScoreFactor: z.number(),
  costWeight: z.number(), balanceWeight: z.number(), usageWeight: z.number(),
});
export type RoutingStrategy = z.infer<typeof strategy>;
export type RoutingPreset = z.infer<typeof routingPresetSchema>;
export type RoutingWeights = z.infer<typeof weights>;
export type RouteRoutingConfig = { version: 1; preset: 'cost'; weights: RoutingWeights };

// 模拟时新通道用负数，尚未保存的路由编号为 0。
export const decisionSchema = z.strictObject({
  requestedModel: z.string(), actualModel: z.string(), matched: z.boolean(),
  routeId: count.optional(), modelPattern: z.string().optional(),
  selectedAccountId: id.optional(), selectedChannelId: z.int().optional(), selectedLabel: z.string().optional(),
  preset: routingPresetSchema.optional(), effectiveWeights: weights.optional(),
  summary: z.array(z.string()),
  candidates: z.array(z.strictObject({
    channelId: z.int(), accountId: id, username: z.string(), siteName: z.string(), tokenName: z.string(),
    sourceModel: z.string().optional(), priority: z.number(), weight: z.number(),
    eligible: z.boolean(), recentlyFailed: z.boolean(), avoidedByRecentFailure: z.boolean(),
    probability: z.number(), reason: z.string(), protocolDisposition: z.enum(['excluded', 'deferred']).optional(),
  })),
});
const channel = z.strictObject({
  id, routeId: id, accountId: id, tokenId: id.nullable(), oauthRouteUnitId: id.nullable(),
  sourceModel: text, priority: z.int().nullable(), sortOrder: z.int(), weight: z.number().nullable(),
  enabled: z.boolean().nullable(), manualOverride: z.boolean().nullable(),
  successCount: count.nullable(), failCount: count.nullable(), totalLatencyMs: count.nullable(), totalCost: z.number().nullable(),
  lastUsedAt: text, lastSelectedAt: text, lastFailAt: text, consecutiveFailCount: count, cooldownLevel: count, cooldownUntil: text,
  account: z.strictObject({
    id, siteId: id, username: text, status: text, balance: z.number().nullable(), oauthProvider: text, identityRevision: count,
  }),
  site: z.strictObject({ id, name: z.string(), url: z.string(), platform: z.string(), status: z.string() }),
  token: z.strictObject({
    id, name: z.string(), accountId: id, enabled: z.boolean().nullable(), isDefault: z.boolean().nullable(),
  }).nullable(),
  routeUnit: z.strictObject({
    id, name: z.string(), strategy: z.string(), memberCount: count,
    members: z.array(z.strictObject({ accountId: id, username: text, siteName: z.string(), cooldownUntil: text.optional() })),
  }).nullable(),
});
export const channelsSchema = z.array(channel);
const choice = z.strictObject({
  id, modelPattern: z.string(), displayName: text, displayIcon: text, routeMode: mode,
  sourceRouteIds: z.array(id), routingStrategy: strategy, enabled: z.boolean().nullable(),
});
const details = choice.extend({
  modelMapping: text, routingConfig: text.optional(),
  decisionSnapshot: decisionSchema.nullable(), decisionRefreshedAt: text,
});
export const routeChoicesSchema = z.array(choice.pick({ id: true, modelPattern: true, displayName: true }));
export const routeSummariesSchema = z.array(details.extend({
  channelCount: count, requestCount: count, enabledChannelCount: count, siteNames: z.array(z.string()),
}));
export const routesSchema = z.array(details.extend({ updatedAt: text, channels: channelsSchema }));
export type ManagedRoute = z.infer<typeof routesSchema>[number];
export type ManagedRouteChannel = z.infer<typeof channel>;
export type RouteSummary = z.infer<typeof routeSummariesSchema>[number];

const routeFields = z.strictObject({
  modelPattern: z.string().optional(), displayName: text.optional(), displayIcon: text.optional(), modelMapping: text.optional(),
  routeMode: mode.optional(), sourceRouteIds: z.union([z.tuple([]), batchIdsSchema]).optional(),
  routingStrategy: strategy.optional(), routingPreset: routingPresetSchema.optional(), enabled: z.boolean().optional(),
});
export type RouteWritePayload = z.infer<typeof routeFields>;
function validPreset({ routingPreset, routingStrategy }: RouteWritePayload) {
  return !routingPreset || !routingStrategy || routingStrategy === (routingPreset === 'stable' ? 'stable_first' : 'weighted');
}
export const createRouteSchema = routeFields.refine(input =>
  input.routeMode === 'explicit_group' ? !!input.displayName?.trim() && !!input.sourceRouteIds?.length : !!input.modelPattern?.trim(),
).refine(validPreset);
export const routeVersionSchema = z.strictObject({ id, expectedUpdatedAt: text.optional() });
export const updateRouteSchema = routeFields.extend(routeVersionSchema.shape).refine(({ id, expectedUpdatedAt, ...patch }) =>
  Object.keys(patch).length > 0);
export const setRoutesEnabledSchema = z.strictObject({ ids: batchIdsSchema, enabled: z.boolean() });
const channelFields = z.strictObject({
  id, tokenId: id.nullable().optional(), sourceModel: text.optional(), priority: count.optional(), sortOrder: count.optional(),
  weight: z.number().nonnegative().optional(), enabled: z.boolean().optional(), expectedIdentityRevision: count.optional(),
});
function batchOf<T extends z.ZodType<{ id: number }>>(schema: T) {
  return z.array(schema).min(1).refine(items => new Set(items.map(item => item.id)).size <= BATCH_ID_LIMIT);
}
export const createChannelsSchema = z.strictObject({
  routeId: id, channels: batchOf(channelFields.extend({ accountId: id })),
});
export const updateChannelsSchema = z.strictObject({
  updates: batchOf(channelFields.extend({ expectedRouteId: id.optional() })
    .refine(({ id, expectedRouteId, expectedIdentityRevision, ...patch }) => Object.keys(patch).length > 0)),
});
/** 新通道还没有数据库 ID，请求中的 id 标识草稿行。同一账号可添加多个来源模型。 */
export type ChannelCreate = z.infer<typeof createChannelsSchema>['channels'][number];
export type ChannelUpdate = z.infer<typeof updateChannelsSchema>['updates'][number];
export const removeChannelSchema = z.strictObject({ id, expectedRouteId: id.optional() });
const receipt = z.strictObject({ result: batchResultSchema, retryRouteIds: z.array(id) });
function validSync({ result, retryRouteIds }: z.infer<typeof receipt>) {
  return (result.summary.syncFailed > 0) === (retryRouteIds.length > 0)
    && new Set(retryRouteIds).size === retryRouteIds.length
    && result.items.every(item => item.write === 'updated' || item.sync === 'notRequired');
}
export const routeReceiptSchema = receipt.refine(validSync);
export const createdRouteSchema = routeReceiptSchema.refine(({ result }) =>
  result.summary.total === 1 && result.summary.updated === 1);
export const updatedRouteSchema = receipt.extend({ updatedAt: text }).refine(validSync)
  .refine(({ result: { summary }, updatedAt }) =>
    summary.total === 1 && (!summary.updated || !!updatedAt) && (!summary.failed || updatedAt === null));
export const createdChannelsSchema = receipt.extend({
  channels: z.record(z.string(), z.strictObject({ id, tokenId: id.nullable() })),
}).refine(validSync).refine(({ result, channels }) =>
  Object.keys(channels).length === result.summary.total - result.summary.failed
  && result.items.every(item => Object.hasOwn(channels, item.id) === (item.write !== 'failed')));
export const retrySyncSchema = batchResultSchema.refine(({ items }) =>
  items.every(item => item.write === 'failed' || (item.write === 'unchanged' && item.sync !== 'notRequired')));
export const copiedRouteSchema = z.strictObject({ id });
export const cooldownSchema = z.strictObject({ clearedChannels: count });
export const routeTaskSchema = z.strictObject({ taskId: backgroundTaskWatchSchema.shape.taskId, reused: z.boolean() });
export const rebuildSchema = z.strictObject({
  models: count, createdRoutes: count, createdChannels: count, removedChannels: count, removedRoutes: count,
  rebuiltPatternRoutes: count, patternRouteCreatedChannels: count, patternRouteRemovedChannels: count,
});
export const matchesSchema = z.strictObject({ matches: z.array(z.string()), error: z.string().optional() });
const options = { refreshPricingCatalog: z.boolean().optional(), persistSnapshots: z.boolean().optional() };
export const routeDecisionsSchema = z.strictObject({ routeIds: batchIdsSchema, ...options });
const model = z.string().trim().min(1);
export const modelDecisionsSchema = z.strictObject({
  models: z.array(model).transform(items => [...new Set(items)]).pipe(z.array(model).min(1).max(BATCH_ID_LIMIT)), ...options,
});
const pair = z.strictObject({ routeId: id, model });
export const scopedDecisionsSchema = z.strictObject({
  items: z.array(pair).transform(items => [...new Map(items.map(item => [JSON.stringify(item), item])).values()])
    .pipe(z.array(pair).min(1).max(BATCH_ID_LIMIT)), ...options,
});
export const decisionsSchema = z.strictObject({ decisions: z.record(z.string(), decisionSchema) });
export const scopedDecisionResultSchema = z.strictObject({
  decisions: z.record(z.string(), z.record(z.string(), decisionSchema)),
});

const draftId = z.union([id, z.string().min(1).max(100)]);
export const routePreviewPayloadSchema = z.strictObject({
  route: routeFields.omit({ displayIcon: true }).extend({
    id: id.optional(), modelPattern: model.max(500), displayName: z.string().max(500).nullable().optional(),
    routeMode: mode.default('pattern'), sourceRouteIds: z.array(id).max(500).default([]), enabled: z.boolean(),
    channels: z.array(z.strictObject({
      id: draftId, accountId: id, tokenId: id.nullable(), oauthRouteUnitId: id.nullable().optional(),
      sourceModel: z.string().max(500).nullable(), priority: count, sortOrder: count.optional(),
      weight: z.number().nonnegative(), enabled: z.boolean(),
    })).max(2000),
  }).refine(validPreset),
  model: model.max(500), protocol: z.enum(conversationProtocols).optional(), iterations: z.int().min(1).max(1000),
  seed: z.int().optional(),
});
export type RoutePreviewPayload = z.output<typeof routePreviewPayloadSchema>;
export type RouteDraftPreview = z.input<typeof routePreviewPayloadSchema>;
export const previewResultSchema = z.strictObject({
  snapshotAt: z.string(), iterations: id, counts: z.record(z.string(), count),
  decision: decisionSchema, channelIds: z.record(z.string(), draftId),
});
