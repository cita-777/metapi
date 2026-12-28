import { routingPresetSchema } from '../../shared/routeDefaults.js';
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
  routingPreset: routingPresetSchema.optional(),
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
    return '路由模式无效，应为字符串';
  }
  if (firstPath === 'modelPattern') {
    return '模型匹配规则无效，应为字符串';
  }
  if (firstPath === 'displayName') {
    return '显示名称无效，应为字符串或空值';
  }
  if (firstPath === 'displayIcon') {
    return '显示图标无效，应为字符串或空值';
  }
  if (firstPath === 'modelMapping') {
    return '模型映射无效，应为字符串或空值';
  }
  if (firstPath === 'routingPreset') return '路由预设无效，仅支持 balanced、stable 或 cost';
  if (firstPath === 'routingStrategy') {
    return '路由策略无效，应为字符串';
  }
  if (firstPath === 'enabled') {
    return '启用状态无效，应为布尔值';
  }
  if (firstPath === 'sourceRouteIds') {
    return '来源路由列表无效，应为正整数数组';
  }
  if (firstPath === 'ids') {
    return '路由 ID 列表无效，应为正整数数组';
  }
  if (firstPath === 'action') {
    return '批量操作类型无效，应为字符串';
  }
  if (firstPath === 'accountId') {
    return '连接 ID 无效，应为正整数';
  }
  if (firstPath === 'tokenId') {
    return '账号令牌 ID 无效，应为正整数或空值';
  }
  if (firstPath === 'sourceModel') {
    return '来源模型无效，应为字符串或空值';
  }
  if (firstPath === 'priority') {
    return '优先级无效，应为数字';
  }
  if (firstPath === 'weight') {
    return '权重无效，应为数字';
  }
  if (firstPath === 'refreshModels') {
    return '刷新模型开关无效，应为布尔值';
  }
  if (firstPath === 'wait') {
    return '等待参数无效，应为布尔值';
  }
  if (firstPath === 'channels' && thirdPath === 'accountId') {
    return '通道连接 ID 无效，应为正整数';
  }
  if (firstPath === 'channels' && thirdPath === 'tokenId') {
    return '通道令牌 ID 无效，应为正整数或空值';
  }
  if (firstPath === 'channels' && thirdPath === 'sourceModel') {
    return '通道来源模型无效，应为字符串';
  }
  if (firstPath === 'channels') {
    return '通道列表格式无效，应为通道数组';
  }
  return '路由请求参数无效';
}

const parserOptions = { formatError: formatTokenRoutePayloadError };

export const parseTokenRouteCreatePayload = createPayloadParser(tokenRoutePayloadSchema, parserOptions);
export const parseTokenRouteUpdatePayload = createPayloadParser(tokenRoutePayloadSchema, parserOptions);
export const parseTokenRouteBatchPayload = createPayloadParser(batchActionPayloadSchema, parserOptions);
export const parseRouteChannelCreatePayload = createPayloadParser(routeChannelCreatePayloadSchema, parserOptions);
export const parseRouteChannelBatchCreatePayload = createPayloadParser(routeChannelBatchCreatePayloadSchema, parserOptions);
export const parseRouteChannelUpdatePayload = createPayloadParser(routeChannelUpdatePayloadSchema, parserOptions);
export const parseRouteRebuildPayload = createPayloadParser(routeRebuildPayloadSchema, parserOptions);
