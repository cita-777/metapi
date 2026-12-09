export function ensureResponseId(rawId: string, createFallback = () => `resp_${Date.now()}`): string {
  const trimmed = rawId.trim() || createFallback();
  return trimmed.startsWith('resp_') ? trimmed : `resp_${trimmed}`;
}
