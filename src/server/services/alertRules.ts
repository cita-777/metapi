export function isCloudflareChallenge(message?: string | null): boolean {
  if (!message) return false;
  const text = message.toLowerCase();
  return text.includes('cloudflare') || text.includes('cf challenge') || text.includes('challenge required');
}

export function isCloudflareTunnelError(message?: string | null): boolean {
  const text = message?.toLowerCase() ?? '';
  return text.includes('cloudflare tunnel error') || text.includes('error 1033') || text.includes('unable to resolve it');
}

const SESSION_TOKEN_REBIND_HINT = '请在中转站重新生成系统访问令牌后重新绑定账号';

function isEndpointDispatchDeniedMessage(message?: string | null): boolean {
  if (!message) return false;
  const text = message.toLowerCase();
  return (
    /does\s+not\s+allow\s+\/v1\/[a-z0-9/_:-]+\s+dispatch/i.test(message)
    || text.includes('dispatch denied')
  );
}

function containsHttpStatus(message: string | null | undefined, status: number): boolean {
  if (!message) return false;
  return new RegExp(`(?:^|\\b)(?:http\\s*)?${status}(?:\\b|:)`, 'i').test(message);
}

export function isCheckinUserMismatch(message?: string | null): boolean {
  return !!message && /new-api-user|user[ _-]?id|用户\s*(?:id|编号)|登录用户/i.test(message)
    && /不匹配|不一致|不相?符|mismatch|does(?: not|n't) match|not match/i.test(message);
}

export function isTokenExpiredError(input: { status?: number; message?: string | null; inferStatusFromMessage?: boolean }): boolean {
  const rawMessage = input.message || '';
  const text = rawMessage.toLowerCase();
  if (isEndpointDispatchDeniedMessage(rawMessage) || isCheckinUserMismatch(rawMessage)) return false;

  // NewAPI-like sites may return this when session context is missing for an action,
  // which does not always mean the account token is expired.
  if (text.includes('未登录且未提供 access token') || text.includes('not logged in and no access token provided')) return false;
  if (text.includes('new-api-user') && /(?:未提供|缺少|缺失|无效|missing|required|invalid)/.test(text)) return false;

  // 明确的凭据失效优先于上游复用的 invalid_request_error 等通用错误类型。
  const credential = '(?:(?:access|refresh|auth|session|bearer)\\s+)?token(?!\\s+(?:count|limit|length|budget)\\b)|api[ _-]?key|jwt';
  if (
    /\b(?:invalid_api_key|incorrect_api_key|invalid_token|token_expired|expired_token)\b/.test(text)
    || /\bincorrect\s+api[ _-]?key(?:\s+provided)?\b/.test(text)
    || new RegExp(`\\b(?:invalid|expired|revoked)\\s+(?:${credential})\\b`, 'i').test(text)
    || new RegExp(`\\b(?:${credential})\\s+(?:(?:is|has(?:\\s+been)?)\\s+)?(?:invalid|expired|revoked)\\b`, 'i').test(text)
    || /(?:token|令牌|密钥)\s*(?:已|已经)?(?:无效|过期|失效)/i.test(text)
    || /(?:无效|过期|失效)的?\s*(?:访问令牌|令牌|密钥)/.test(text)
  ) return true;

  // 部分上游把参数、模型或计费错误也返回为 401，不能据此使整个账户过期。
  if (
    /\b(?:invalid_argument|invalid_request_error|context_length_exceeded)\b/.test(text)
    || /\b(?:input|output|total|maximum|context)[ _-]+(?:tokens?|length)\b/.test(text)
    || /\bmodel\b[^\n]{0,160}\b(?:not supported|not found|does not exist)\b/.test(text)
    || text.includes('not supported for format')
    || /\b(?:billing|payment|insufficient_quota|quota_exceeded)\b/.test(text)
    || /(?:余额不足|额度不足|模型不支持|不支持的模型|上下文.{0,12}(?:超出|超过))/.test(text)
  ) return false;

  // 结构化回执可关闭状态码推断，避免将请求编号误判为 HTTP 状态。保留旧调用的嵌套错误识别。
  if (input.status === 401 || (input.inferStatusFromMessage !== false && containsHttpStatus(rawMessage, 401))
    || /\bauthentication_error\b/.test(text)) return true;
  return false;
}

export function appendSessionTokenRebindHint(message?: string | null): string {
  const raw = message?.trim() ?? '';
  if (!raw) return raw;
  if (raw.includes(SESSION_TOKEN_REBIND_HINT)) return raw;

  const text = raw.toLowerCase();
  const looksLikeInvalidAccessToken = (
    raw.includes('无权进行此操作，access token 无效') ||
    /invalid\s+access\s+token/.test(text) ||
    /access\s+token\s+is\s+invalid/.test(text) ||
    /access\s+token.*无效/.test(raw)
  );
  if (!looksLikeInvalidAccessToken) return raw;

  return `${raw}，${SESSION_TOKEN_REBIND_HINT}`;
}

/** 只用于失败的签到结果：成功的消息里也可能提到“不支持签到补签”。 */
export function isUnsupportedCheckinMessage(message?: string | null): boolean {
  if (!message) return false;
  const text = message.toLowerCase();
  return (
    text.includes('check-in feature is not enabled') ||
    text.includes('未开启签到') || text.includes('签到功能未开启') ||
    text.includes('invalid url (post /api/user/checkin)') ||
    (text.includes('http 404') && text.includes('/api/user/checkin')) ||
    text.includes('checkin endpoint not found') ||
    text.includes('check-in is not supported') ||
    text.includes('checkin is not supported') ||
    text.includes('does not support checkin') ||
    text.includes('not support checkin') ||
    text.includes('签到接口不存在') ||
    text.includes('签到端点不存在') ||
    text.includes('不支持签到')
  );
}

export function isAlreadyCheckedInMessage(message?: string | null, mode: 'legacy' | 'confirmed' = 'legacy'): boolean {
  if (!message) return false;
  const text = message.trim();
  if (!text) return false;
  // 有状态接口的站点只接受明确的重复签到回执，不能把“无法确认是否已签到”计作成功。
  if (mode === 'confirmed') {
    return /^(?:重复签到|(?:您|你)?(?:今日|今天)?已(?:经)?签到(?:过)?(?:啦|了)?)[。.!！]?$/.test(text)
      || /^(?:you (?:have )?)?already (?:checked in(?: today)?|signed in today)[.!]?$/i.test(text);
  }
  const normalized = text.toLowerCase();
  return (
    normalized.includes('already checked in') ||
    normalized.includes('already signed') ||
    normalized.includes('already sign in') ||
    text.includes('今日已签到') ||
    text.includes('今天已签到') ||
    text.includes('今天已经签到') ||
    text.includes('今日已经签到') ||
    text.includes('已经签到') ||
    text.includes('已签到') ||
    text.includes('重复签到') ||
    text.includes('签到过')
  );
}

export function checkinVerificationKind(message?: string | null): 'PoW' | 'Turnstile' | undefined {
  if (!message) return;
  if (/\bpow\b|工作量证明/i.test(message)) return 'PoW';
  if (/turnstile/i.test(message) && /token|校验|验证|manual|verification|required/i.test(message)) return 'Turnstile';
}

export function isManualVerificationRequiredMessage(message?: string | null): boolean {
  return !!checkinVerificationKind(message);
}

export const MANUAL_CHECKIN_MESSAGES = {
  PoW: '人工签到：需要 PoW 工作量证明',
  Turnstile: '站点开启了 Turnstile 校验，需要人工签到',
} as const;
