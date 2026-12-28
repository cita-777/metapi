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

export function wallClockFormatter(timezone: string) {
  const formatter = new Intl.DateTimeFormat('sv-SE', {
    timeZone: timezone, year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23',
  });
  return (value: Date) => formatter.format(value);
}

// 即使是历史数据，凭据也可能混在上游报错、模型名、站点地址或通知正文中。
export function sanitizeDisplayText(value: string): string;
export function sanitizeDisplayText(value: string | null): string | null;
export function sanitizeDisplayText(value: string | null): string | null {
  if (!value) return value;
  return value
    .replace(/(https?:\/\/)[^/\s@]+@/gi, '$1[redacted]@')
    .replace(/\b(?:set-)?cookie["']?\s*[:=][^\r\n]*/gi, 'Cookie: [redacted]')
    .replace(/\b(?:bearer|basic)\s+[^\s"',;\]}]+/gi, '[redacted]')
    .replace(/\b(?:authorization|(?:x-)?(?:api[-_]?)?key|(?:api|access|refresh|id|auth)?[-_]?token|session(?:[-_]?id)?|password|secret|client[-_]?secret|x-metapi-[\w-]+)["']?\s*[:=]\s*["']?[^\s"',;&\]}]+/gi, '[redacted]')
    .replace(/\b(?:sk-[\w.-]{5,}|AIza[\w-]{20,}|eyJ[\w-]+\.[\w-]+\.[\w-]+)/g, '[redacted]');
}
