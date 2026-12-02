import { checkinMessages, findCheckinPreset, type CheckinPresetSummary, type CheckinRunResult } from './catalogue.js';
import { normalizeSessionToken, parseSiteUrl, requestPreset, type PresetRequestInput } from './transport.js';

export type RunPresetCheckinInput = PresetRequestInput & { presetId: string; platform: string };
export type VerificationState = 'verified' | 'unverified' | 'not_applicable';
export type PresetExecution = CheckinRunResult & {
  rewardKind?: CheckinPresetSummary['rewardKind'];
  verificationState?: VerificationState;
  refreshedBalance?: number;
};

/** Read only the balance field from the site session's management endpoint. */
async function readBalance(input: RunPresetCheckinInput, siteUrl: URL, token: string): Promise<number | undefined> {
  try {
    const reply = await requestPreset(input, siteUrl, token, 'GET', '/api/v1/auth/me');
    if (reply.refusal || reply.status !== 200) return undefined;
    const body = reply.body as { code?: unknown; data?: { balance?: unknown } } | null;
    const amount = body?.data?.balance;
    const numeric = typeof amount === 'string' && amount.trim() ? Number(amount) : amount;
    return body?.code === 0 && typeof numeric === 'number' && Number.isFinite(numeric) ? numeric : undefined;
  } catch {
    return undefined;
  }
}

/** Read status and send at most one daily claim if the preset recognizes it as claimable. */
export async function runPresetCheckin(input: RunPresetCheckinInput): Promise<PresetExecution> {
  const preset = findCheckinPreset(input.presetId, input.platform);
  if (!preset) return { kind: 'failed', message: '签到预设不存在或不适用于此站点平台' };

  const siteUrl = parseSiteUrl(input.site.url);
  if (!siteUrl) return { kind: 'failed', message: '签到站点地址无效' };

  const token = normalizeSessionToken(input.accessToken);
  if (!token) {
    return { kind: 'failed', message: '缺少有效的签到访问令牌' };
  }

  try {
    const status = preset.matchStatus(await requestPreset(input, siteUrl, token, 'GET', preset.statusPath));
    if (!status) return { kind: 'failed', message: '签到状态响应与预设不匹配' };
    if (status.kind === 'claimed') {
      return { kind: 'already_claimed', message: checkinMessages.already_claimed };
    }
    if (status.kind !== 'claimable') {
      return { kind: status.kind, message: checkinMessages[status.kind] };
    }
    if (preset.automationMode === 'recognize_only') {
      return { kind: 'manual_verification_required', message: checkinMessages.manual_verification_required };
    }
    const baseline = preset.rewardKind === 'balance' ? status.balance ?? await readBalance(input, siteUrl, token) : undefined;
    const claim = await requestPreset(input, siteUrl, token, 'POST', preset.claimPath);
    const outcome = preset.interpretClaim(claim);
    if (outcome.kind !== 'claimed') return { ...outcome, rewardKind: preset.rewardKind };
    if (preset.rewardKind !== 'balance') {
      return { ...outcome, rewardKind: preset.rewardKind, verificationState: 'not_applicable' };
    }
    const refreshedBalance = await readBalance(input, siteUrl, token);
    const verificationState = baseline !== undefined && refreshedBalance !== undefined && refreshedBalance > baseline
      ? 'verified' : outcome.reward > 0 ? 'unverified' : 'not_applicable';
    return { ...outcome, rewardKind: preset.rewardKind, verificationState, refreshedBalance };
  } catch {
    return { kind: 'failed', message: '签到请求失败' };
  }
}
