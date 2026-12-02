import { checkinMessages, findCheckinPreset, type CheckinPresetSummary, type CheckinRunResult } from './catalogue.js';
import { normalizeSessionToken, parseSiteUrl, requestPreset, type PresetRequestInput } from './transport.js';

export type RunPresetCheckinInput = PresetRequestInput & {
  presetId: string;
  platform: string;
  refreshSession?: () => Promise<string | null>;
};
export type VerificationState = 'verified' | 'unverified' | 'not_applicable';
export type PresetExecution = CheckinRunResult & {
  rewardKind?: CheckinPresetSummary['rewardKind'];
  verificationState?: VerificationState;
  refreshedBalance?: number;
  failureCode?: 'preset_mismatch';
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

  let token = normalizeSessionToken(input.accessToken);
  if (!token) {
    return { kind: 'failed', message: '缺少有效的签到访问令牌' };
  }

  const metadata = { rewardKind: preset.rewardKind };
  let refreshed = false;
  const refresh = async () => {
    if (refreshed || !input.refreshSession) return false;
    refreshed = true;
    const updated = normalizeSessionToken(await input.refreshSession());
    if (!updated) return false;
    token = updated;
    return true;
  };
  const readStatus = () => requestPreset(input, siteUrl, token!, 'GET', preset.statusPath);
  try {
    let reply = await readStatus();
    if (reply.status === 401 && reply.refusal !== 'blocked' && await refresh()) reply = await readStatus();
    if (reply.refusal) return { ...metadata, kind: 'failed', message: '签到状态查询失败' };
    const status = preset.matchStatus(reply);
    if (!status) return { ...metadata, kind: 'failed', failureCode: 'preset_mismatch', message: '签到状态响应与预设不匹配' };
    if (preset.automationMode === 'recognize_only' && status.manualWaiting === false) {
      return { ...metadata, kind: 'manual_verification_required', message: '该预设仅支持人工签到，当前无需操作' };
    }
    if (status.kind === 'claimed') {
      return { ...metadata, kind: 'already_claimed', message: checkinMessages.already_claimed };
    }
    if (status.kind !== 'claimable') {
      return { ...metadata, kind: status.kind, message: checkinMessages[status.kind] };
    }
    if (preset.automationMode === 'recognize_only') {
      return { ...metadata, kind: 'manual_verification_required', message: checkinMessages.manual_verification_required };
    }
    const baseline = preset.rewardKind === 'balance' ? status.balance ?? await readBalance(input, siteUrl, token) : undefined;
    // A submitted claim consumes the only POST even if its response is lost or rejected.
    const claim = await requestPreset(input, siteUrl, token!, 'POST', preset.claimPath).catch(() => null);
    if (claim?.refusal === 'blocked') return { ...metadata, kind: 'failed', message: '签到请求被防护拦截' };
    if (!claim || claim.status === 401 || (claim.body === null && (claim.refusal === 'temporary_failure'
      || (claim.status >= 200 && claim.status < 300 && !claim.refusal)))) {
      if (claim?.status === 401) await refresh();
      const resolved = await readStatus();
      if (!resolved.refusal && preset.matchStatus(resolved)?.kind === 'claimed') {
        return { ...metadata, kind: 'already_claimed', message: checkinMessages.already_claimed };
      }
      return { ...metadata, kind: 'failed', message: '签到结果未能确认，未重复提交' };
    }
    if (claim.refusal) return { ...metadata, kind: 'failed', message: '签到请求失败' };
    const outcome = preset.interpretClaim(claim);
    if (outcome.kind !== 'claimed') return { ...outcome, rewardKind: preset.rewardKind };
    if (preset.rewardKind !== 'balance') {
      return { ...outcome, rewardKind: preset.rewardKind, verificationState: 'not_applicable' };
    }
    const refreshedBalance = await readBalance(input, siteUrl, token!);
    const verificationState = baseline !== undefined && refreshedBalance !== undefined && refreshedBalance > baseline
      ? 'verified' : outcome.reward > 0 ? 'unverified' : 'not_applicable';
    return { ...outcome, rewardKind: preset.rewardKind, verificationState, refreshedBalance };
  } catch {
    return { kind: 'failed', message: '签到请求失败' };
  }
}
