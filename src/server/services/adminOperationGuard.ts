import type { ZodType } from 'zod';
import { db } from '../db/index.js';
import { insertEvent } from './eventStore.js';
import { formatUtcSqlDateTime } from './localTimeService.js';
import { createRateLimitCheck } from '../middleware/requestRateLimit.js';

const status = {
  INVALID_INPUT: 400, OLD_TOKEN_MISMATCH: 403, FORBIDDEN: 403, NOT_FOUND: 404,
  CONFLICT: 409, RATE_LIMITED: 429, OPERATION_FAILED: 500, UPSTREAM_FAILED: 502,
};

export class AdminOperationError extends Error {
  readonly statusCode: number;
  constructor(readonly code: keyof typeof status, message: string, readonly retryAfterSec?: number) {
    super(message);
    this.statusCode = status[code];
  }
}

export function parseAdminInput<T>(schema: ZodType<T>, input: unknown, message = '请求参数无效'): T {
  const result = schema.safeParse(input);
  // 未知字段名也可能带凭据，不向调用者转发原始 ZodError。
  if (!result.success) throw new AdminOperationError('INVALID_INPUT', message);
  return result.data;
}

export function adminRateLimit(bucket: string, max: number) {
  const check = createRateLimitCheck({ bucket, max, windowMs: 60_000 });
  return (clientIp: string) => {
    const limit = check(clientIp);
    if (!limit.allowed) throw new AdminOperationError('RATE_LIMITED', '请求过于频繁，请稍后再试', limit.retryAfterSec);
    limit.record();
  };
}

export async function guardAdminOperation<T>(message: string, run: () => Promise<T>): Promise<T> {
  try {
    return await run();
  } catch (error) {
    if (error instanceof AdminOperationError) throw error;
    if (error instanceof Error && 'statusCode' in error && error.statusCode === 409) {
      throw new AdminOperationError('CONFLICT', '操作冲突，请核实当前状态');
    }
    // 驱动错误可能带 SQL 参数、连接串或上游响应。提交结果不明时禁止重发。
    throw new AdminOperationError('OPERATION_FAILED', message);
  }
}

export async function recordSettingsEvent(title: string, message: string, type: 'status' | 'token' = 'status', level: 'info' | 'warning' = 'info') {
  try {
    await insertEvent(db, {
      type, title, message, level, relatedType: 'settings', createdAt: formatUtcSqlDateTime(new Date()),
    });
  } catch { /* 事件写入失败不能改变主操作的结果。 */ }
}
