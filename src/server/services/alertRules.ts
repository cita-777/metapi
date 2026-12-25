export function isCloudflareChallenge(message?: string | null): boolean {
  if (!message) return false;
  const text = message.toLowerCase();
  return text.includes('cloudflare') || text.includes('cf challenge') || text.includes('challenge required');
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

export function isTokenExpiredError(input: { status?: number; message?: string | null }): boolean {
  const rawMessage = input.message || '';
  const text = rawMessage.toLowerCase();
  if (isEndpointDispatchDeniedMessage(rawMessage)) return false;

  // NewAPI-like sites may return this when session context is missing for an action,
  // which does not always mean the account token is expired.
  if (text.includes('未登录且未提供 access token') || text.includes('not logged in and no access token provided')) return false;
  if (text.includes('new-api-user') && /(?:不匹配|无效|missing|mismatch|invalid)/.test(text)) return false;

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

  if (input.status === 401 || containsHttpStatus(rawMessage, 401) || /\bauthentication_error\b/.test(text)) return true;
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

export function isUnsupportedCheckinMessage(message?: string | null): boolean {
  if (!message) return false;
  const text = message.toLowerCase();
  return (
    text.includes('invalid url (post /api/user/checkin)') ||
    (text.includes('http 404') && text.includes('/api/user/checkin')) ||
    text.includes('checkin endpoint not found') ||
    text.includes('check-in is not supported') ||
    text.includes('checkin is not supported') ||
    text.includes('does not support checkin') ||
    text.includes('not support checkin')
  );
}

export function isAlreadyCheckedInMessage(message?: string | null): boolean {
  if (!message) return false;
  const text = message.trim();
  if (!text) return false;
  const normalized = text.toLowerCase();
  return (
    normalized.includes('already checked in') ||
    normalized.includes('already signed') ||
    normalized.includes('already sign in') ||
    text.includes('\u4eca\u65e5\u5df2\u7b7e\u5230') ||
    text.includes('\u4eca\u5929\u5df2\u7b7e\u5230') ||
    text.includes('\u4eca\u5929\u5df2\u7ecf\u7b7e\u5230') ||
    text.includes('\u4eca\u65e5\u5df2\u7ecf\u7b7e\u5230') ||
    text.includes('\u5df2\u7ecf\u7b7e\u5230') ||
    text.includes('\u5df2\u7b7e\u5230') ||
    text.includes('\u91cd\u590d\u7b7e\u5230') ||
    text.includes('\u7b7e\u5230\u8fc7')
  );
}

export function isManualVerificationRequiredMessage(message?: string | null): boolean {
  if (!message) return false;
  const text = message.toLowerCase();
  return (
    text.includes('turnstile token \u4e3a\u7a7a') ||
    (text.includes('turnstile') && (text.includes('token') || text.includes('\u6821\u9a8c') || text.includes('\u9a8c\u8bc1')))
  );
}
