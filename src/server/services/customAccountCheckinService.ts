import { db, schema } from '../db/index.js';
import { eq } from 'drizzle-orm';
import type { CustomCheckinResult } from '../shared/siteCheckin.js';
import { parseSiteCheckinConfig, type CustomCheckinConfig } from '../shared/siteCheckin.js';
import { executeCustomCheckin } from './customCheckinService.js';
import { getSub2ApiAuthFromExtraConfig } from './accountExtraConfig.js';
import { isManagedSub2ApiTokenDue, isSub2ApiPlatform } from './sub2apiManagedAuth.js';
import { refreshSub2ApiManagedSessionSingleflight } from './sub2apiRefreshSingleflight.js';
import { isRefreshBackoffActive } from './refreshBackoff.js';
import { hasUncertainDailyClaimToday } from './customCheckinPersistenceService.js';

type Account = typeof schema.accounts.$inferSelect;
type Site = typeof schema.sites.$inferSelect;

export async function runCustomAccountCheckin(account: Account, site: Site, config: CustomCheckinConfig, statusOnly = false): Promise<CustomCheckinResult> {
  let current = account;
  let didRefresh = false;
  const managed = getSub2ApiAuthFromExtraConfig(current.extraConfig);
  const canRefresh = isSub2ApiPlatform(site.platform) && !!managed?.refreshToken && !isRefreshBackoffActive(managed.refreshRetryAtMs, Date.now());
  const refresh = async () => {
    didRefresh = true;
    // A background refresh may have completed since this caller loaded its row.
    const latest = await db.select().from(schema.accounts).where(eq(schema.accounts.id, account.id)).get();
    if (latest && latest.accessToken !== current.accessToken) { current = latest; return; }
    const renewed = await refreshSub2ApiManagedSessionSingleflight({ account: current, site, currentAccessToken: current.accessToken, currentExtraConfig: current.extraConfig });
    current = { ...current, accessToken: renewed.accessToken, extraConfig: renewed.extraConfig };
  };
  if (canRefresh && isManagedSub2ApiTokenDue(managed?.tokenExpiresAt)) {
    try { await refresh(); } catch { /* Existing AT may still be valid. */ }
  }
  if (config.schedule.mode === 'daily' && await hasUncertainDailyClaimToday(account.id, config.schedule.timeZone) && !statusOnly) {
    return { success: false, outcome: 'claim_uncertain', claimUncertain: true, message: '今日领取结果不明确；不会自动重试，请先读取本站签到状态' };
  }
  let outcome = await executeCustomCheckin({ account: current, site, config, statusOnly });
  if (outcome.outcome === 'auth_required' && canRefresh && !didRefresh) {
    try {
      await refresh();
      // A confirmed authentication rejection did not perform a claim; re-read
      // status with the refreshed session before making another claim attempt.
      outcome = await executeCustomCheckin({ account: current, site, config, statusOnly });
    } catch { /* Preserve the safe authentication error, not refresh payloads. */ }
  }
  return outcome;
}

export async function readAccountCheckinStatus(siteId: number, accountId: number): Promise<CustomCheckinResult | null> {
  const rows = await db.select().from(schema.accounts)
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(eq(schema.accounts.id, accountId)).all();
  const row = rows[0];
  if (!row || row.sites.id !== siteId) return null;
  if (row.sites.status === 'disabled') return { success: false, outcome: 'inactive', message: '站点已禁用' };
  let config;
  try { config = parseSiteCheckinConfig(row.sites.checkinConfig); }
  catch { return { success: false, outcome: 'config_error', message: '已保存的签到配置无效' }; }
  if (config?.mode !== 'custom') return { success: false, outcome: 'config_error', message: '此站点尚未配置自定义签到' };
  return runCustomAccountCheckin(row.accounts, row.sites, config, true);
}
