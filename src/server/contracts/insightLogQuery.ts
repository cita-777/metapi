import { z } from 'zod';

export const insightLogQuerySchema = z
  .object({
    limit: z.coerce.number().int().positive().max(100).optional(),
    offset: z.coerce.number().int().nonnegative().optional(),
    status: z.enum(['all', 'success', 'failed', 'retried']).optional(),
    search: z.string().max(500).optional(),
    accountId: z.coerce.number().int().positive().optional(),
    siteId: z.coerce.number().int().positive().optional(),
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
