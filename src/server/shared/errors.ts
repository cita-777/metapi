export function errorMessage(error: unknown, fallback?: string): string {
  if (fallback === undefined) return error instanceof Error ? error.message : String(error);
  // 有兜底文案的入口原本也接受驱动或适配器抛出的带 message 属性的对象。
  return (error as { message?: string } | null)?.message || fallback;
}

export function summarizeError(error: unknown, fallback: string): string {
  if (error instanceof Error && error.message) return errorMessage(error);
  return String(error || fallback);
}

export function parseStatusFromFailureMessage(message: string): number | null {
  const matched = message.match(/\bHTTP\s+(\d{3})\b/i);
  if (!matched) return null;
  const status = Number.parseInt(matched[1] || '', 10);
  return Number.isFinite(status) ? status : null;
}

export function summarizeTaskError(error: unknown): string {
  if (error instanceof Error && error.message) return error.message;
  if (typeof error === 'string' && error.trim()) return error.trim();
  if (error && typeof error === 'object') {
    try {
      return JSON.stringify(error);
    } catch {
      return '未知错误';
    }
  }
  return '未知错误';
}

// Drizzle 的 message 和堆栈可能附带完整 SQL 和参数。后台日志与检查点只保留错误类别和驱动代码。
export function backgroundErrorSummary(error: unknown): string {
  const cause = error instanceof Error && error.cause ? error.cause : error;
  const code = cause && typeof cause === 'object' && 'code' in cause ? cause.code : null;
  if (typeof code === 'string' && code.length <= 64 && /^(?:[0-9A-Z]{5}|ER_[A-Z0-9_]+|SQLITE_[A-Z0-9_]+|E[A-Z]+)$/.test(code)) {
    return code;
  }
  if (cause instanceof RangeError) return 'RangeError';
  if (cause instanceof TypeError) return 'TypeError';
  return 'Error';
}

export function createBackgroundErrorReporter(scope: string) {
  let nextWarningAt = 0;
  return (error: unknown) => {
    const now = Date.now();
    if (now < nextWarningAt) return;
    nextWarningAt = now + 60_000;
    console.warn(`[${scope}] 后台任务失败 (${backgroundErrorSummary(error)})`);
  };
}
