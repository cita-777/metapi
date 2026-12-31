import { z } from 'zod';

const MAX_CONFIG_URL_LENGTH = 8192;
export const configUrlText = z.string().trim().max(MAX_CONFIG_URL_LENGTH, `URL 不能超过 ${MAX_CONFIG_URL_LENGTH} 个字符`);

export const modelKeyCreationIdError = '新建 OpenRouter 模型 Key 需要 UUID 格式的 creationId，重试时请沿用同一个值';
