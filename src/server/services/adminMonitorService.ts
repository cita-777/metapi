import { eq } from 'drizzle-orm';
import { emptyCommandSchema, monitorSettingsSchema } from '../../shared/adminOperations.js';
import { config } from '../config.js';
import { db, schema } from '../db/index.js';
import { parseSettingValue, upsertSetting } from '../db/upsertSetting.js';
import { AdminOperationError, adminRateLimit, guardAdminOperation, parseAdminInput } from './adminOperationGuard.js';

const cookieKey = 'monitor_ldoh_cookie';
const sessionSeconds = 7200;
const limitRead = adminRateLimit('monitor-config-read', 30);
const limitWrite = adminRateLimit('monitor-config-write', 10);
const limitSession = adminRateLimit('monitor-session', 10);

function cookieView(cookie: string) {
  const raw = cookie.slice(cookie.indexOf('=') + 1);
  return {
    ldohCookieConfigured: !!cookie,
    ldohCookieMasked: !cookie ? '' : raw.length <= 10 ? raw.slice(0, 2) + '****' : raw.slice(0, 6) + '****' + raw.slice(-4),
  };
}

export async function readMonitorSettings(clientIp: string) {
  limitRead(clientIp);
  return guardAdminOperation('读取监控设置失败', async () => {
    const row = await db.select().from(schema.settings).where(eq(schema.settings.key, cookieKey)).get();
    const cookie = parseSettingValue(row?.value ?? null);
    return cookieView(typeof cookie === 'string' ? cookie : '');
  });
}

export async function saveMonitorSettings(input: unknown, clientIp: string) {
  limitWrite(clientIp);
  const raw = parseAdminInput(monitorSettingsSchema, input).ldohCookie?.trim() ?? '';
  const value = raw.startsWith('ld_auth_session=') ? raw.split(';', 1)[0].slice('ld_auth_session='.length) : raw;
  const cookie = raw ? 'ld_auth_session=' + value : '';
  if (cookie && (cookie.length < 24 || /[;\s\x00-\x1f\x7f]/.test(value))) {
    throw new AdminOperationError('INVALID_INPUT', 'Cookie 格式无效，请填写 ld_auth_session 或其值');
  }
  return guardAdminOperation('监控设置保存失败', async () => {
    await upsertSetting(cookieKey, cookie);
    return cookieView(cookie);
  });
}

// 监控代理只读取同源 HttpOnly Cookie。调用方只把它写入响应头，不进入过程输出。
export function issueMonitorSession(input: unknown, clientIp: string, setCookie: (header: string) => void) {
  limitSession(clientIp);
  parseAdminInput(emptyCommandSchema, input);
  if (/[;\r\n]/.test(config.authToken)) throw new AdminOperationError('CONFLICT', '管理员令牌不适用于监控会话');
  try {
    setCookie(`meta_monitor_auth=${config.authToken}; Path=/monitor-proxy/ldoh; HttpOnly; SameSite=Lax; Max-Age=${sessionSeconds}`);
  } catch {
    throw new AdminOperationError('OPERATION_FAILED', '创建监控会话失败');
  }
  return { expiresAt: new Date(Date.now() + sessionSeconds * 1000).toISOString() };
}
