import { formatUtcSqlDateTime } from './localTimeService.js';

export class AdminDataError extends Error {
  constructor(readonly code: 'READ_FAILED' | 'WRITE_UNCONFIRMED' | 'EXPORT_REJECTED' | 'INVALID_RANGE', message: string) {
    super(message);
    this.name = 'AdminDataError';
  }
}

// Drizzle 的异常可能包含 SQL 和参数。事务抛出后才能在这里替换异常，不能把提交状态未知说成已成功。
export async function withAdminDataErrors<T>(operation: () => Promise<T>, write = false): Promise<T> {
  try {
    return await operation();
  } catch (error) {
    if (error instanceof AdminDataError) throw error;
    if (error instanceof DOMException && error.name === 'AbortError') throw error;
    throw write
      ? new AdminDataError('WRITE_UNCONFIRMED', '无法确认保存结果，请刷新后核实')
      : new AdminDataError('READ_FAILED', '读取数据失败，请稍后重试');
  }
}

// 存储时间只精确到秒。半开区间的两个边界都向上取整，避免纳入起点前或漏掉终点前的同秒记录。
export function utcSecondBoundary(instant: string) {
  return formatUtcSqlDateTime(new Date(Math.ceil(Date.parse(instant) / 1000) * 1000));
}

export function wallClockFormatter(timezone: string, { includeOffset = false } = {}) {
  const formatter = new Intl.DateTimeFormat('en-CA', {
    timeZone: timezone, year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23',
    timeZoneName: includeOffset ? 'longOffset' : undefined,
  });
  return (value: Date) => {
    const parts = Object.fromEntries(formatter.formatToParts(value).map(({ type, value }) => [type, value]));
    const date = [parts.year, parts.month, parts.day].join('-');
    const time = [parts.hour, parts.minute, parts.second].join(':');
    // 回拨日同一时分秒可能有两个偏移，必须逐行取日志发生时的偏移。
    const offset = parts.timeZoneName?.replace('GMT', '') || '+00:00';
    return includeOffset ? date + 'T' + time + offset : date + ' ' + time;
  };
}

const userInfo = /(https?:\/\/)[^/\s@]+@/gi;
const authScheme = /\b(?:bearer|basic)\s+[^\s"',;\]}]+/gi;
const rawKey = /\bAIza[\w-]{20,}/g;
// 前一个 JWT 的签名可能与下一个的头部重叠。只扫描互不重叠的连续词段，命中就隐藏整个词段。
const jwtWord = /[\w.-]+/g;
function containsJwt(word: string) {
  if (!word.includes('eyJ')) return false;
  const parts = word.split('.');
  for (let i = 0; i + 2 < parts.length; i++) {
    if (parts[i + 1] && parts[i + 2] && /eyJ[\w-]/.test(parts[i])) return true;
  }
  return false;
}

const credentialField = /\b(authorization|(?:set-)?cookie|(?:x-)?(?:(?:api|private)[-_]?)?key|(?:api|access|refresh|id|auth|session)?[-_]?token|session(?:[-_]?id)?|password|secret|client[-_]?secret|(?<!-)x-metapi-[\w-]+)(?:\\*["'])?\s*[:=]\s*/gi;

// 模型标识用于精确跳转。短的 sk- 前缀也用于模型命名，不能套用自由文本的宽松掩码。
export function containsModelCredential(value: string) {
  return /\bsk-(?:\w{20,}|(?:proj|svcacct|ant|admin)-[\w-]{16,}|or-v1-[0-9a-fA-F]{32,})/.test(value)
    || (value.match(jwtWord)?.some(containsJwt) ?? false)
    || [rawKey, authScheme, userInfo, credentialField].some(pattern => value.search(pattern) >= 0);
}

function credentialEnd(value: string, start: number, field: string) {
  if (field.endsWith('cookie')) {
    let end = start;
    while (end < value.length && !/[\r\n]/.test(value[end])) end++;
    return end;
  }
  // 先跳过认证方案，后面的凭据本身也可能带引号。
  const scheme = field === 'authorization' ? /[a-z][\w.+-]*[ \t]+/iy : /(?:bearer|basic)[ \t]+/iy;
  scheme.lastIndex = start;
  const begin = scheme.test(value) ? scheme.lastIndex : start;
  let end = begin;
  while (value[end] === '\\') end++;
  const quote = value[end];
  if (quote !== '"' && quote !== "'") {
    while (end < value.length && !/[\s"',;&\]}]/.test(value[end])) end++;
    return end;
  }

  // 原始 JSON 和日志里再次转义的 JSON 都只向前扫描到同一层的闭引号。
  const escapes = end - begin;
  let slashes = 0;
  while (++end < value.length) {
    if (value[end] === quote && slashes === escapes) return end + 1;
    slashes = value[end] === '\\' ? slashes + 1 : 0;
  }
  return end;
}

function redactFields(value: string) {
  const parts: string[] = [];
  let start = 0;
  for (let match; (match = credentialField.exec(value));) {
    parts.push(value.slice(start, match.index), '[redacted]');
    start = credentialEnd(value, credentialField.lastIndex, match[1].toLowerCase());
    credentialField.lastIndex = start;
  }
  return parts.length ? parts.join('') + value.slice(start) : value;
}

// 即使是历史数据，凭据也可能混在上游报错、模型名、站点地址或通知正文中。
export function sanitizeDisplayText(value: string): string;
export function sanitizeDisplayText(value: string | null): string | null;
export function sanitizeDisplayText(value: string | null): string | null {
  if (!value) return value;
  return redactFields(value)
    .replace(userInfo, '$1[redacted]@')
    .replace(authScheme, '[redacted]')
    .replace(jwtWord, word => containsJwt(word) ? '[redacted]' : word)
    .replace(rawKey, '[redacted]')
    .replace(/\bsk-[\w.-]{5,}/g, '[redacted]');
}
