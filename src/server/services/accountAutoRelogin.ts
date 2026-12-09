import { eq } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import { decryptAccountPassword } from './accountCredentialService.js';
import { getAutoReloginConfig, mergeAccountExtraConfig, resolveProxyUrlFromExtraConfig } from './accountExtraConfig.js';
import { getAdapter } from './platforms/index.js';
import type { PlatformAdapter } from './platforms/base.js';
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
  );
  if (!result.success || !result.accessToken) return null;

  // Re-read after the network request: account settings may have changed while
  // login was in flight, and merging into the original snapshot would overwrite
  // those newer fields when the whole extraConfig value is persisted.
  const latestAccount = result.platformUserId
    ? await db.select({ extraConfig: schema.accounts.extraConfig })
      .from(schema.accounts)
      .where(eq(schema.accounts.id, account.id))
      .get()
    : undefined;
  const reloginExtraConfig = result.platformUserId
    ? mergeAccountExtraConfig(
      latestAccount ? latestAccount.extraConfig : account.extraConfig,
      { platformUserId: result.platformUserId },
    )
    : undefined;

  await db.update(schema.accounts)
    .set({
      accessToken: result.accessToken,
      ...(reloginExtraConfig ? { extraConfig: reloginExtraConfig } : {}),
      updatedAt: new Date().toISOString(),
      status: account.status === 'expired' ? 'active' : account.status,
    })
    .where(eq(schema.accounts.id, account.id))
    .run();

  return {
    accessToken: result.accessToken,
    platformUserId: result.platformUserId,
    extraConfig: reloginExtraConfig,
  };
}
