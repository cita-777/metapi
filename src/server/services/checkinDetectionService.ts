import { and, asc, eq, isNull } from 'drizzle-orm';
import { db, schema } from '../db/index.js';
import { checkinDetectionLabels, type CheckinDetection } from '../../shared/checkinDetection.js';
import { detectCheckinPreset, parseCheckinDetection } from './checkinPresets/index.js';
import { getCredentialModeFromExtraConfig, getSub2ApiAuthFromExtraConfig, resolveProxyUrlFromExtraConfig } from './accountExtraConfig.js';
import { getAdapter } from './platforms/index.js';
import { sendNotification } from './notifyService.js';

type DetectionResult = { success: true; detection: CheckinDetection }
  | { success: false; statusCode: number; error: string };
type RefreshSession = (rejectedToken: string) => Promise<string | null>;
type DetectionTask = {
  promise: Promise<DetectionResult>;
  force: boolean;
  refreshSession?: RefreshSession;
};
const inFlight = new Map<string, DetectionTask>();
const siteQueue = new Map<number, Promise<DetectionResult>>();

/** A preset requires a session credential, not a proxy API key. */
export function hasCheckinSession(account: { accessToken: string; extraConfig: string | null }): boolean {
  return getCredentialModeFromExtraConfig(account.extraConfig) !== 'apikey' && !!account.accessToken.trim();
}

/** Expired accounts are only eligible for their own managed check-in, never for management. */
function canProbe(account: typeof schema.accounts.$inferSelect, allowExpired: boolean): boolean {
  return hasCheckinSession(account) && (account.status === 'active'
    || (allowExpired && account.status === 'expired' && !!getSub2ApiAuthFromExtraConfig(account.extraConfig)?.refreshToken));
}

function isReusableDetection(detection: CheckinDetection | null): detection is CheckinDetection {
  return !!detection && detection.state !== 'temporary_failure' && detection.state !== 'needs_login';
}

/** Share probes and state transitions across automatic and management callers. */
export async function detectSiteCheckin(
  siteId: number,
  options: { accountId?: number; force?: boolean; refreshSession?: RefreshSession } = {},
): Promise<DetectionResult> {
  const site = await db.select().from(schema.sites).where(eq(schema.sites.id, siteId)).get();
  if (!site) return { success: false, statusCode: 404, error: '站点不存在' };
  if (site.status === 'disabled') return { success: false, statusCode: 400, error: '站点已禁用' };
  if (!getAdapter(site.platform)?.supportsCheckinPresets) {
    return { success: false, statusCode: 400, error: '此平台不支持签到预设检测' };
  }
  const previous = parseCheckinDetection(site.checkinDetection, site.platform);
  if (!options.force && isReusableDetection(previous)) return { success: true, detection: previous };
  const allowExpired = options.accountId !== undefined && !!options.refreshSession;
  const accounts: (typeof schema.accounts.$inferSelect)[] = await db.select().from(schema.accounts)
    .where(and(eq(schema.accounts.siteId, siteId),
      options.accountId === undefined ? eq(schema.accounts.status, 'active') : eq(schema.accounts.id, options.accountId)))
    .orderBy(asc(schema.accounts.id)).all();
  const account = accounts.find((row) => canProbe(row, allowExpired));
  // Management always selects its first eligible account, including when a different
  // account is already probing. Identical site/account probes share one request sequence.
  const key = JSON.stringify([site.id, site.url, site.platform, site.status, account?.id ?? null]);
  const pending = inFlight.get(key);
  if (pending) {
    // A force caller upgrades queued work before it can take the cached-result exit.
    pending.force ||= !!options.force;
    pending.refreshSession ??= options.refreshSession;
    return pending.promise;
  }
  const queued = siteQueue.get(siteId);
  const task: DetectionTask = { force: !!options.force, refreshSession: options.refreshSession, promise: run() };
  siteQueue.set(siteId, task.promise);
  inFlight.set(key, task);
  return task.promise;

  /** Wait for preceding site work before reading the current configuration and credentials. */
  async function run(): Promise<DetectionResult> {
    try {
      await queued?.catch(() => {});
      const current = await db.select().from(schema.sites).where(eq(schema.sites.id, siteId)).get();
      if (!current || current.url !== site.url || current.platform !== site.platform || current.status !== site.status) {
        return { success: false, statusCode: 409, error: '签到检测期间站点设置已变更，请重试' };
      }
      const latest = parseCheckinDetection(current.checkinDetection, current.platform);
      if (!task.force && isReusableDetection(latest)) return { success: true, detection: latest };
      const selected = account && await db.select().from(schema.accounts)
        .where(and(eq(schema.accounts.id, account.id), eq(schema.accounts.siteId, siteId))).get();
      return await detectAndSave(current, selected && canProbe(selected, allowExpired) ? selected : undefined, latest, task);
    } finally {
      if (siteQueue.get(siteId) === task.promise) siteQueue.delete(siteId);
      if (inFlight.get(key) === task) inFlight.delete(key);
    }
  }
}

/** Save the canonical result before emitting a transition-only warning. */
async function detectAndSave(
  site: typeof schema.sites.$inferSelect,
  account: typeof schema.accounts.$inferSelect | undefined,
  previous: CheckinDetection | null,
  task: DetectionTask,
): Promise<DetectionResult> {
  const siteId = site.id;
  const accountProxyUrl = account ? resolveProxyUrlFromExtraConfig(account.extraConfig) : undefined;
  let accessToken = account?.accessToken;
  let detection = await detectCheckinPreset({
    platform: site.platform, site, accountId: account?.id ?? null,
    accessToken,
    accountProxyUrl,
  });
  if (detection.state === 'needs_login' && account && task.refreshSession) {
    const refreshedToken = await task.refreshSession(account.accessToken);
    if (refreshedToken) {
      accessToken = refreshedToken;
      detection = await detectCheckinPreset({
        platform: site.platform, site, accountId: account.id,
        accessToken,
        accountProxyUrl,
      });
    }
  }
  // Compare-and-set also protects against identity edits and another process winning the transition.
  const updated = await db.update(schema.sites).set({ checkinDetection: JSON.stringify(detection) })
    .where(and(eq(schema.sites.id, siteId), eq(schema.sites.url, site.url), eq(schema.sites.platform, site.platform),
      eq(schema.sites.status, site.status),
      site.checkinDetection == null ? isNull(schema.sites.checkinDetection) : eq(schema.sites.checkinDetection, site.checkinDetection)))
    .run();
  if (!updated.changes) {
    return { success: true, detection: { state: 'temporary_failure', detectedAt: new Date().toISOString(), accountId: detection.accountId } };
  }
  if (detection.state !== 'matched' && detection.state !== 'temporary_failure' && detection.state !== previous?.state) {
    // Persistence precedes notification; a failed notification must not undo a detection decision.
    try {
      await sendNotification('签到检测需要处理', `${site.name}：${checkinDetectionLabels[detection.state]}`, 'warning');
    } catch { /* Keep the persisted state even when notification delivery fails. */ }
  }
  return { success: true, detection };
}
