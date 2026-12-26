import { z } from 'zod';

const MAX_CONFIG_URL_LENGTH = 8192;
export const configUrlText = z.string().trim().max(MAX_CONFIG_URL_LENGTH, `URL 不能超过 ${MAX_CONFIG_URL_LENGTH} 个字符`);

// 同一表单的提交 ID 和 USD 限额由连接、令牌两个新建入口共用。
export const modelKeyCreationIdError = '新建 OpenRouter 模型 Key 需要 UUID 格式的 creationId，重试时请沿用同一个值';
export const modelKeyCreationFields = {
  creationId: z.string().uuid().toLowerCase().optional(),
  limitUsd: z.number().positive().optional(),
};

export const batchActionPayloadSchema = z.object({
  ids: z.array(z.number().int().positive()).optional(),
  action: z.string().optional(),
}).passthrough();

export const modelsPayloadSchema = z.object({
  models: z.array(z.string()).optional(),
}).passthrough();
