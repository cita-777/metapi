import { z } from 'zod';

// 三种数据库的主键都放得下 32 位整数，更大的值在 Postgres 里会报错。
const recordId = z.coerce.number().int().positive().max(2_147_483_647);

export const insightLogQuerySchema = z
  .object({
    limit: z.coerce.number().int().positive().max(100).optional(),
    offset: z.coerce.number().int().nonnegative().optional(),
    status: z.enum(['all', 'success', 'failed', 'retried']).optional(),
    search: z.string().max(500).optional(),
    accountId: recordId.optional(),
    siteId: recordId.optional(),
    downstreamApiKeyId: recordId.optional(),
    clientFamily: z.string().trim().min(1).max(64).optional(),
    accessType: z.enum(['account', 'oauth', 'unknown']).optional(),
    terminationReason: z
      .enum(['completed', 'upstream_error', 'client_abort', 'timeout', 'unknown'])
      .optional(),
    from: z.iso.datetime().optional(),
    to: z.iso.datetime().optional(),
    export: z
      .enum(['1', '0'])
      .transform((value) => value === '1')
      .optional(),
  })
  .refine((value) => !value.from || !value.to || Date.parse(value.from) < Date.parse(value.to), {
    message: '开始时间必须早于结束时间',
    path: ['from'],
  });
