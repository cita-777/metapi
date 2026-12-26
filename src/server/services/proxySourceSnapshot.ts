import { normalizePlatformAlias } from '../../shared/platformIdentity.js';
import { z } from 'zod';
import { getCredentialModeFromExtraConfig } from './accountExtraConfig.js';
import { getOauthInfoFromAccount } from './oauth/oauthAccount.js';

const snapshotSchema = z
  .object({
    version: z.literal(1),
    siteId: z.number().int().positive(),
    platform: z.string(),
    siteName: z.string(),
    credentialType: z.enum(['apikey', 'session', 'oauth']),
    provider: z.string().nullable(),
    accountIdentityRevision: z.number().int().positive(),
    tokenId: z.number().int().positive().nullable(),
    tokenRevision: z.number().int().positive().nullable(),
    accountId: z.number().int().positive().optional(),
  })
  .strict();
export type ProxySourceSnapshot = Readonly<z.infer<typeof snapshotSchema>>;

// 旧日志可能只能从重绑记录还原站点。不要为其补造账号名、凭据类型、令牌或代次。
const siteOnlySchema = snapshotSchema.pick({ version: true, siteId: true, platform: true })
  .extend({ kind: z.literal('site') }).strict();
const storedSource = z.union([snapshotSchema, siteOnlySchema]);
type StoredSource = Pick<ProxySourceSnapshot, 'version' | 'siteId' | 'platform'> & Partial<ProxySourceSnapshot>;

export function serializeHistoricalSite(siteId: number, platform: string): string {
  return JSON.stringify(siteOnlySchema.parse({ version: 1, kind: 'site', siteId, platform }));
}

export function captureProxySourceSnapshot(input: {
  site: { id: number; platform: string; name: string };
  account: {
    id?: number;
    identityRevision?: number;
    extraConfig?: string | null;
    oauthProvider?: string | null;
    oauthAccountKey?: string | null;
    oauthProjectId?: string | null;
    oauthQuota?: string | null;
    oauthConnection?: string | null;
  };
  token: { id: number; revision?: number } | null;
}): ProxySourceSnapshot {
  const provider = getOauthInfoFromAccount(input.account)?.provider ?? null;
  return Object.freeze({
    version: 1,
    siteId: input.site.id,
    platform: normalizePlatformAlias(input.site.platform),
    siteName: input.site.name,
    credentialType: provider
      ? 'oauth'
      : input.token || getCredentialModeFromExtraConfig(input.account.extraConfig) === 'apikey'
        ? 'apikey'
        : 'session',
    provider,
    accountId: input.account.id,
    accountIdentityRevision: input.account.identityRevision ?? 1,
    tokenId: input.token?.id ?? null,
    tokenRevision: input.token?.revision ?? null,
  });
}

export function parseProxySourceSnapshot(
  value: string | null | undefined,
): StoredSource | null {
  if (!value) return null;
  try {
    const result = storedSource.safeParse(JSON.parse(value));
    return result.success ? result.data : null;
  } catch {
    return null;
  }
}
