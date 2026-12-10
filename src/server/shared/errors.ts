export function errorMessage(error: unknown, fallback?: string): string {
  if (fallback === undefined) return error instanceof Error ? error.message : String(error);
  // 有兜底文案的入口原本也接受驱动或适配器抛出的带 message 属性的对象。
  return (error as { message?: string } | null)?.message || fallback;
}

export function summarizeError(error: unknown, fallback: string): string {
  if (error instanceof Error && error.message) return errorMessage(error);
  return String(error || fallback);
}

export function summarizeTaskError(error: unknown): string {
  if (error instanceof Error && error.message) return error.message;
  if (typeof error === 'string' && error.trim()) return error.trim();
  if (error && typeof error === 'object') {
    try {
      return JSON.stringify(error);
    } catch {
      return 'unknown error';
    }
  }
  return 'unknown error';
}
