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
    platform: input.site.platform,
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
): ProxySourceSnapshot | null {
  if (!value) return null;
  try {
    const result = snapshotSchema.safeParse(JSON.parse(value));
    return result.success ? result.data : null;
  } catch {
    return null;
  }
}
