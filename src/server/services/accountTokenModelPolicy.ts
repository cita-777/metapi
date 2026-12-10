export function normalizeAccountTokenModelAllowlist(models: readonly string[] | null): string[] | null {
  if (models === null) return null;
  const normalized = [...new Set(models.map((model) => model.trim()).filter(Boolean))];
  return normalized.length > 0 ? normalized : null;
}

export function serializeAccountTokenModelAllowlist(models: readonly string[] | null): string | null {
  const normalized = normalizeAccountTokenModelAllowlist(models);
  return normalized === null ? null : JSON.stringify(normalized);
}

/** Invalid persisted policy denies every model; only null means unrestricted. */
export function readAccountTokenModelAllowlist(value: string | null | undefined): string[] | null {
  if (value == null) return null;
  try {
    const parsed: unknown = JSON.parse(value);
    if (!Array.isArray(parsed) || !parsed.every((model): model is string => typeof model === 'string')) return [];
    return [...new Set(parsed.map((model) => model.trim()).filter(Boolean))];
  } catch {
    return [];
  }
}

export function isAccountTokenModelAllowed(policy: string | null | undefined, resolvedUpstreamModel: string): boolean {
  const models = readAccountTokenModelAllowlist(policy);
  return models === null || models.includes(resolvedUpstreamModel.trim());
}

export function isAccountTokenCurrentIdentity(
  token: { accountId: number; accountIdentityRevision?: number; identityStatus?: string },
  account: { id: number; identityRevision?: number },
): boolean {
  if (token.accountId !== account.id || token.identityStatus === 'quarantined') return false;
  return (token.accountIdentityRevision ?? 1) === (account.identityRevision ?? 1);
}
