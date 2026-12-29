export function parseBatchApiKeys(input: unknown): string[] {
  if (Array.isArray(input)) {
    return Array.from(new Set(
      input
        .map((item) => String(item || '').trim())
        .filter((item) => item.length > 0),
    ));
  }

  const raw = String(input || '').trim();
  if (!raw) return [];

  return Array.from(new Set(
    raw
      .split(/[\r\n,，;；\s]+/)
      .map((item) => item.trim())
      .filter((item) => item.length > 0),
  ));
}

export function buildBatchApiKeyConnectionName(baseName: string | null | undefined, index: number, total: number): string {
  const normalized = baseName?.trim() ?? '';
  if (!normalized) return '';
  const suffix = total > 1 ? ` #${index + 1}` : '';
  // displayName 的 120 个码点包含序号。按完整字素截取，避免切开组合表情。
  let remaining = 120 - suffix.length;
  if (normalized.length <= remaining) return normalized + suffix;
  let prefix = '';
  for (const { segment } of new Intl.Segmenter().segment(normalized)) {
    remaining -= Array.from(segment).length;
    if (remaining < 0) break;
    prefix += segment;
  }
  return (prefix.trimEnd() + suffix).trimStart();
}
