import { z } from 'zod';

const count = z.int().nonnegative();
const counts = {
  scanned: count, supported: count, unsupported: count, inconclusive: count,
  skipped: count, updatedRows: count,
};

const account = z.strictObject({
  accountId: z.int().positive(),
  siteId: z.int().positive(),
  status: z.enum(['success', 'failed', 'skipped', 'cancelled']),
  ...counts,
  message: z.string(),
  items: z.array(z.strictObject({
    kind: z.enum(['account', 'token']),
    rowId: z.int().positive(),
    modelName: z.string(),
    status: z.enum([
      'supported', 'unsupported', 'inconclusive', 'skipped', 'timeout',
      'failed', 'cancelled', 'not_started', 'write_unconfirmed',
    ]),
  })),
});

// 成功和失败共用同一份回执。在交给通用任务服务之前校验，禁止透传探测目标、凭据或异常。
export const modelProbeResultSchema = z.strictObject({
  outcome: z.enum(['completed', 'cancelled', 'infrastructure_error']),
  rebuild: z.enum(['unchanged', 'deferred', 'needs_verification', 'completed', 'failed']),
  results: z.array(account),
  summary: z.strictObject({
    ...counts,
    totalAccounts: count, success: count, failed: count, cancelled: count, skippedModels: count,
    rebuiltRoutes: z.boolean(),
  }),
});

export type ModelAvailabilityProbeExecutionResult = z.infer<typeof modelProbeResultSchema>;
export type ModelAvailabilityProbeAccountResult = z.infer<typeof account>;
