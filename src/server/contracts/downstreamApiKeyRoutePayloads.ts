import { z } from 'zod';
import { createPayloadParser } from './payloadParser.js';

const downstreamExcludedCredentialRefSchema = z.union([
  z.object({
    kind: z.literal('account_token'),
    siteId: z.union([z.number(), z.string()]),
    accountId: z.union([z.number(), z.string()]),
    tokenId: z.union([z.number(), z.string()]),
  }),
  z.object({
    kind: z.literal('default_api_key'),
    siteId: z.union([z.number(), z.string()]),
    accountId: z.union([z.number(), z.string()]),
  }),
]);

const downstreamApiKeyPayloadSchema = z.object({
  name: z.string().optional(),
  key: z.string().optional(),
  description: z.union([z.string(), z.null()]).optional(),
  groupName: z.union([z.string(), z.null()]).optional(),
  tags: z.union([z.string(), z.array(z.string())]).optional(),
  enabled: z.boolean().optional(),
  expiresAt: z.union([z.string(), z.null()]).optional(),
  maxCost: z.union([z.number(), z.string(), z.null()]).optional(),
  maxRequests: z.union([z.number(), z.string(), z.null()]).optional(),
  supportedModels: z.union([z.string(), z.array(z.string())]).optional(),
  allowedRouteIds: z.union([z.string(), z.array(z.union([z.number(), z.string()]))]).optional(),
  siteWeightMultipliers: z.union([
    z.string(),
    z.record(z.string(), z.union([z.number(), z.string()])),
  ]).optional(),
  excludedSiteIds: z.union([z.string(), z.array(z.union([z.number(), z.string()]))]).optional(),
  excludedCredentialRefs: z.union([z.string(), z.array(downstreamExcludedCredentialRefSchema)]).optional(),
}).passthrough();

const downstreamApiKeyBatchPayloadSchema = z.object({
  ids: z.array(z.number().int().positive()).optional(),
  action: z.string().optional(),
  expectedUpdatedAt: z.record(z.string().regex(/^[1-9]\d*$/), z.string().min(1)).optional(),
  groupOperation: z.string().optional(),
  groupName: z.union([z.string(), z.null()]).optional(),
  tagOperation: z.string().optional(),
  tags: z.union([z.string(), z.array(z.string())]).optional(),
}).passthrough();

export type DownstreamApiKeyBatchPayload = z.output<typeof downstreamApiKeyBatchPayloadSchema>;
export type DownstreamApiKeyPayload = z.output<typeof downstreamApiKeyPayloadSchema>;

function formatDownstreamApiKeyPayloadError(error: z.ZodError): string {
  const [firstPath] = error.issues[0].path;
  if (!firstPath) {
    return '参数无效：请求体必须是对象';
  }
  if (firstPath === 'name') {
    return '密钥名称无效，应为字符串';
  }
  if (firstPath === 'key') {
    return '密钥值无效，应为字符串';
  }
  if (firstPath === 'description') {
    return '备注说明无效，应为字符串或空值';
  }
  if (firstPath === 'groupName') {
    return '分组名称无效，应为字符串或空值';
  }
  if (firstPath === 'tags') {
    return '标签格式无效，应为字符串或字符串数组';
  }
  if (firstPath === 'enabled') {
    return '启用状态无效，应为布尔值';
  }
  if (firstPath === 'expiresAt') {
    return '过期时间无效，应为字符串或空值';
  }
  if (firstPath === 'maxCost') {
    return '额度上限无效，应为数字、字符串或空值';
  }
  if (firstPath === 'maxRequests') {
    return '请求次数上限无效，应为数字、字符串或空值';
  }
  if (firstPath === 'supportedModels') {
    return '可用模型列表无效，应为字符串或字符串数组';
  }
  if (firstPath === 'allowedRouteIds') {
    return '允许的路由范围无效，应为字符串或数组';
  }
  if (firstPath === 'siteWeightMultipliers') {
    return '站点权重倍率无效，应为 JSON 对象或字符串';
  }
  if (firstPath === 'excludedSiteIds') {
    return '排除站点列表无效，应为字符串或数组';
  }
  if (firstPath === 'excludedCredentialRefs') {
    return '排除凭据列表无效，应为 JSON 字符串或数组';
  }
  if (firstPath === 'ids') {
    return '密钥 ID 列表无效，应为正整数数组';
  }
  if (firstPath === 'expectedUpdatedAt') {
    return '密钥更新时间格式无效';
  }
  if (firstPath === 'action') {
    return '批量操作类型无效，应为字符串';
  }
  if (firstPath === 'groupOperation') {
    return '分组操作类型无效，应为字符串';
  }
  if (firstPath === 'tagOperation') {
    return '标签操作类型无效，应为字符串';
  }
  return '参数无效';
}

const parserOptions = { formatError: formatDownstreamApiKeyPayloadError };

export const parseDownstreamApiKeyPayload = createPayloadParser(downstreamApiKeyPayloadSchema, parserOptions);
export const parseDownstreamApiKeyBatchPayload = createPayloadParser(downstreamApiKeyBatchPayloadSchema, parserOptions);
