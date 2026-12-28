import { and, eq } from 'drizzle-orm';
import { adminRotationSchema } from '../../shared/adminOperations.js';
import { config } from '../config.js';
import { db, runtimeDbDialect, schema } from '../db/index.js';
import { exactTextMatch } from '../db/textComparison.js';
import { maskSecret } from '../shared/values.js';
import { AdminOperationError, adminRateLimit, guardAdminOperation, parseAdminInput, recordSettingsEvent } from './adminOperationGuard.js';
import { serializeRuntimeSettingsWrite } from './runtimeSettingsService.js';

const limitRotation = adminRateLimit('auth-change', 3);
let session = new AbortController();

export function adminSessionSignal() {
  return session.signal;
}

export function readAdminCredential() {
  return { masked: maskSecret(config.authToken) };
}

// clientIp 来自通过管理鉴权的请求上下文。先计数再校验，和旧入口共用同一个窗口。
export async function rotateAdminCredential(input: unknown, clientIp: string) {
  limitRotation(clientIp);
  const { oldToken, newToken } = parseAdminInput(adminRotationSchema, input, '请填写当前令牌和至少 6 个字符的新令牌');
  return guardAdminOperation('管理员令牌保存结果未确认，请核实登录状态', () => serializeRuntimeSettingsWrite(async () => {
    if (oldToken !== config.authToken) throw new AdminOperationError('OLD_TOKEN_MISMATCH', '旧 Token 验证失败');
    const { settings } = schema;
    const key = 'auth_token';
    const value = JSON.stringify(newToken);
    await db.transaction(async (tx: typeof db) => {
      const existing = await tx.select().from(settings).where(eq(settings.key, key)).get();
      if (!existing) {
        await tx.insert(settings).values({ key, value }).run();
        return;
      }
      const updated = await tx.update(settings).set({ value }).where(and(
        eq(settings.key, key),
        exactTextMatch(settings.value, JSON.stringify(oldToken), runtimeDbDialect),
      )).run();
      if (updated.changes !== 1) throw new AdminOperationError('CONFLICT', '登录令牌已变化，请重新登录');
    });
    config.authToken = newToken;
    const previous = session;
    session = new AbortController();
    previous.abort();
    await recordSettingsEvent('管理员登录令牌已更新', '管理员登录 Token 已被修改，请使用新 Token 登录。', 'token', 'warning');
    // 发起方凭自己提交的新值刷新会话，其他设备重新登录。响应不携带凭据。
    return { success: true, session: 'refresh' as const };
  }));
}
