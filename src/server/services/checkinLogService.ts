import { z } from 'zod';
import { normalizePlatformAlias } from '../../shared/platformIdentity.js';
import { hasCheckinSession } from './checkinDetectionService.js';
import { getAdapter } from './platforms/index.js';
import type { schema } from '../db/index.js';
import { listCheckinPresets } from './checkinPresets/index.js';
import { classifyFailureReason } from './failureReasonService.js';

const presetLabels = new Map(listCheckinPresets().map(({ id, label }) => [id, label]));

export function describeCheckinLog({ message, status, presetId }: Pick<typeof schema.checkinLogs.$inferSelect, 'message' | 'status' | 'presetId'>) {
  const failureReason = classifyFailureReason({ message, status });
  const outcomeLabel = !presetId && failureReason.code !== 'unknown_error'
    ? failureReason.title
    : message?.trim() || (status === 'success' ? '签到成功' : status === 'skipped' ? '签到已跳过' : '签到失败');
  return { presetLabel: presetId ? (presetLabels.get(presetId) ?? presetId) : null, outcomeLabel };
}

const identitySchema = z.object({
  version: z.literal(1), accountId: z.int().positive(), accountName: z.string().nullable(),
  siteId: z.int().positive(), siteName: z.string(), platform: z.string().transform(normalizePlatformAlias),
  accountIdentityRevision: z.int().positive(), credentialType: z.string(),
});

export function checkinLogIdentity(raw: string | null) {
  try {
    return identitySchema.safeParse(JSON.parse(raw ?? 'null')).data ?? null;
  } catch {
    return null;
  }
}

/** 历史筛选和领取共用同一资格判断。只认仍关联原连接、原站点和原代次的记录。 */
export function canRetryCheckin(
  log: Pick<typeof schema.checkinLogs.$inferSelect, 'accountId' | 'status'>,
  identity: ReturnType<typeof checkinLogIdentity>,
  account: Pick<typeof schema.accounts.$inferSelect, 'id' | 'identityRevision' | 'checkinEnabled' | 'status' | 'accessToken' | 'extraConfig' | 'oauthProvider'> | null,
  site: Pick<typeof schema.sites.$inferSelect, 'id' | 'platform' | 'status' | 'checkinPreset'> | null,
) {
  if (!account || !site || !identity || (log.status !== 'failed' && log.status !== 'skipped')
    || log.accountId !== account.id || identity.accountId !== account.id || identity.accountIdentityRevision !== account.identityRevision
    || identity.siteId !== site.id || identity.platform !== normalizePlatformAlias(site.platform) || identity.credentialType !== 'session'
    || account.status !== 'active' || !account.checkinEnabled || account.oauthProvider || !hasCheckinSession(account)
    || site.status === 'disabled') return false;
  const adapter = getAdapter(site.platform);
  return !!(adapter?.supportsCheckin || (adapter?.supportsCheckinPresets && site.checkinPreset !== 'none'));
}
