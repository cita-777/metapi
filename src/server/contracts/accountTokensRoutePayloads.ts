import { z } from 'zod';
import { createPayloadParser } from './payloadParser.js';
import { modelKeyCreationIdError, modelKeyCreationFields, batchActionPayloadSchema } from './sharedPayloadSchemas.js';

const accountTokenCreatePayloadSchema = z.object({
  ...modelKeyCreationFields,
  expectedIdentityRevision: z.number().int().positive().optional(),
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
  if (firstPath === 'creationId') return modelKeyCreationIdError;
  if (firstPath === 'limitUsd') return '消费限额必须是正数（USD）';
  if (firstPath === 'accountId') {
    return '连接 ID 无效，应为正整数';
  }
  if (firstPath === 'token') {
    return '令牌内容无效，应为字符串';
  }
  if (firstPath === 'name') {
    return '令牌名称无效，应为字符串';
  }
  if (firstPath === 'enabled') {
    return '启用状态无效，应为布尔值';
  }
  if (firstPath === 'isDefault') {
    return '默认令牌设置无效，应为布尔值';
  }
  if (firstPath === 'source') {
    return '令牌来源无效，应为字符串';
  }
  if (firstPath === 'group') {
    return '令牌分组无效，应为字符串';
  }
  if (firstPath === 'unlimitedQuota') {
    return '不限额度设置无效，应为布尔值';
  }
  if (firstPath === 'modelLimitsEnabled') {
    return '模型限制开关无效，应为布尔值';
  }
  if (firstPath === 'ids') {
    return '令牌 ID 列表无效，应为正整数数组';
  }
  if (firstPath === 'action') {
    return '批量操作类型无效，应为字符串';
  }
  if (firstPath === 'wait') {
    return '等待参数无效，应为布尔值';
  }
  return '账号令牌请求参数无效';
}

const parserOptions = { formatError: formatAccountTokenPayloadError };

export const parseAccountTokenCreatePayload = createPayloadParser(accountTokenCreatePayloadSchema, parserOptions);
export const parseAccountTokenBatchPayload = createPayloadParser(batchActionPayloadSchema, parserOptions);
export const parseAccountTokenUpdatePayload = createPayloadParser(accountTokenUpdatePayloadSchema, parserOptions);
export const parseAccountTokenSyncAllPayload = createPayloadParser(accountTokenSyncAllPayloadSchema, parserOptions);
