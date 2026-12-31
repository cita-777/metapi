import { and, eq, sql } from 'drizzle-orm';
import { runtimeDbDialect, schema } from '../db/index.js';
import { exactTextMatch } from '../db/textComparison.js';
import { decryptAccountPassword } from './accountCredentialService.js';
import { getAutoReloginConfig, mergeAccountExtraConfig, resolveProxyUrlFromExtraConfig } from './accountExtraConfig.js';
import { getAdapter } from './platforms/index.js';
import type { PlatformAdapter } from './platforms/base.js';
import { withUnchangedSite } from './siteWriteScope.js';
import { withAccountProxyOverride } from './siteProxy.js';

type AutoReloginResult = {
  accessToken: string;
  platformUserId?: number;
  extraConfig?: string;
};

export async function tryAutoRelogin(
  account: typeof schema.accounts.$inferSelect,
  site: typeof schema.sites.$inferSelect,
  adapter: PlatformAdapter | undefined = getAdapter(site.platform),
): Promise<AutoReloginResult | null> {
  if (!adapter) return null;
  const relogin = getAutoReloginConfig(account.extraConfig);
  if (!relogin) return null;

  const password = decryptAccountPassword(relogin.passwordCipher);
  if (!password) return null;

  const result = await withAccountProxyOverride(
    resolveProxyUrlFromExtraConfig(account.extraConfig),
    () => adapter.login(site.url, relogin.username, password),
  ).catch((error: unknown) => ({ error }));

  return withUnchangedSite(site, async (tx) => {
    if ('error' in result) throw result.error;
    if (!result.success || !result.accessToken) return null;

    // Re-read after the network request: account settings may have changed while
    // login was in flight, and merging into the original snapshot would overwrite
    // those newer fields when the whole extraConfig value is persisted.
    const owner = and(
      eq(schema.accounts.id, account.id),
      eq(schema.accounts.siteId, site.id),
      eq(schema.accounts.identityRevision, account.identityRevision),
    );
    const latest = await tx.select().from(schema.accounts).where(owner).get();
    if (!latest || latest.status === 'disabled') return null;
    const reloginExtraConfig = result.platformUserId
      ? mergeAccountExtraConfig(latest.extraConfig, { platformUserId: result.platformUserId })
      : undefined;

    const saved = await tx.update(schema.accounts)
      .set({
        accessToken: result.accessToken,
        ...(reloginExtraConfig ? { extraConfig: reloginExtraConfig } : {}),
        updatedAt: new Date().toISOString(),
        status: latest.status === 'expired' ? 'active' : latest.status,
      })
      .where(and(
        owner,
        sql`${schema.accounts.status} = ${latest.status}`,
        exactTextMatch(schema.accounts.accessToken, account.accessToken, runtimeDbDialect),
        exactTextMatch(schema.accounts.extraConfig, latest.extraConfig, runtimeDbDialect),
      ))
      .run();
    if (saved.changes !== 1) return null;

    return {
      accessToken: result.accessToken,
      platformUserId: result.platformUserId,
      extraConfig: reloginExtraConfig,
    };
  });
}
