import { z } from 'zod';
import { createPayloadParser } from './payloadParser.js';
import { modelKeyCreationIdError, modelKeyCreationFields, batchActionPayloadSchema, modelsPayloadSchema } from './sharedPayloadSchemas.js';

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
  autoCreateModelKey: z.boolean().optional(),
  ...modelKeyCreationFields,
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
  status: z.literal('disabled').optional(),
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
  if (firstPath === 'creationId') return modelKeyCreationIdError;
  if (firstPath === 'limitUsd') return '消费限额必须是正数（USD）';
  if (firstPath === 'siteId') {
    return '站点 ID 无效，应为正整数';
  }
  if (firstPath === 'accessToken') {
    return '访问令牌无效，应为字符串';
  }
  if (firstPath === 'username') {
    return '用户名无效，应为字符串';
  }
  if (firstPath === 'password') {
    return '密码无效，应为字符串';
  }
  if (firstPath === 'apiToken') {
    return 'API Key 无效，应为字符串或空值';
  }
  if (firstPath === 'accessTokens') {
    return '批量令牌列表无效，应为字符串数组';
  }
  if (firstPath === 'checkinEnabled') {
    return '自动签到开关无效，应为布尔值';
  }
  if (firstPath === 'unitCost') {
    return '单价配置无效，应为数字或空值';
  }
  if (firstPath === 'credentialMode') {
    return '凭据模式无效，仅支持 auto、session 或 apikey';
  }
  if (firstPath === 'skipModelFetch') {
    return '跳过模型拉取开关无效，应为布尔值';
  }
  if (firstPath === 'isPinned') {
    return '置顶设置无效，应为布尔值';
  }
  if (firstPath === 'sortOrder') {
    return '显示顺序无效，应为非负整数';
  }
  if (firstPath === 'proxyUrl') {
    return '代理地址无效，应为字符串或空值';
  }
  if (firstPath === 'ids') {
    return '连接 ID 列表无效，应为正整数数组';
  }
  if (firstPath === 'action') {
    return '批量操作类型无效，应为字符串';
  }
  if (firstPath === 'platformUserId') {
    return '站点用户 ID 无效，应为正整数';
  }
  if (firstPath === 'refreshToken') {
    return '刷新令牌无效，应为字符串或空值';
  }
  if (firstPath === 'tokenExpiresAt') {
    return '令牌过期时间无效，应为数字、字符串或空值';
  }
  if (firstPath === 'accountId') {
    return '账号 ID 无效';
  }
  if (firstPath === 'wait') {
    return '等待参数无效，应为布尔值';
  }
  if (firstPath === 'models') {
    return '模型列表无效，应为字符串数组';
  }
  return '连接请求参数无效';
}

const parserOptions = { formatError: formatAccountsPayloadError };

export const parseAccountListQuery = createPayloadParser(accountListQuerySchema, {
  formatError: (error) => {
    const field = error.issues[0]?.path[0];
    return field ? `连接查询参数 ${String(field)} 无效` : '连接查询参数无效';
  },
});
export const parseAccountCreatePayload = createPayloadParser(accountCreatePayloadSchema, parserOptions);
export const parseAccountUpdatePayload = createPayloadParser(accountUpdatePayloadSchema, parserOptions);
export const parseAccountBatchPayload = createPayloadParser(batchActionPayloadSchema, parserOptions);
export const parseAccountRebindSessionPayload = createPayloadParser(accountRebindSessionPayloadSchema, parserOptions);
export const parseAccountHealthRefreshPayload = createPayloadParser(accountHealthRefreshPayloadSchema, parserOptions);
export const parseAccountLoginPayload = createPayloadParser(accountLoginPayloadSchema, parserOptions);
export const parseAccountVerifyTokenPayload = createPayloadParser(accountVerifyTokenPayloadSchema, parserOptions);
export const parseAccountManualModelsPayload = createPayloadParser(modelsPayloadSchema, parserOptions);
