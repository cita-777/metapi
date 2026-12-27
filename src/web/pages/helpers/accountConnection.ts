export function resolveAccountCredentialMode(account: any): 'session' | 'apikey' {
  const rawMode = String(account?.credentialMode || '').trim().toLowerCase();
  if (rawMode === 'apikey') return 'apikey';
  if (rawMode === 'session') return 'session';
  if (typeof account?.capabilities?.proxyOnly === 'boolean') {
    return account.capabilities.proxyOnly ? 'apikey' : 'session';
  }
  return typeof account?.accessToken === 'string' && account.accessToken.trim()
    ? 'session'
    : 'apikey';
}

export type SyncableAccount = {
  id: number;
  hasModelKey?: boolean;
  identityRevision?: number;
  siteId?: number;
  username?: string | null;
  accessToken?: string | null;
  status?: string | null;
  credentialMode?: string | null;
  capabilities?: {
    proxyOnly?: boolean;
  } | null;
  site?: {
    platform?: string;
    status?: string | null;
    name?: string | null;
  } | null;
};

export function isAccountSyncable(account: SyncableAccount): boolean {
  return resolveAccountCredentialMode(account) === 'session'
    && account.status === 'active'
    && account.site?.status !== 'disabled';
}

export function parsePositiveInt(input: string | null): number {
  const normalized = (input || '').trim();
  if (!/^\d+$/.test(normalized)) return 0;
  const value = Number.parseInt(normalized, 10);
  if (!Number.isFinite(value) || value <= 0) return 0;
  return value;
}

export { isTruthyFlag } from '../../domain/navigationFocus.js';
