import { checkinMessages, findCheckinPreset, type CheckinPresetSummary, type CheckinRunResult } from './catalogue.js';
import { normalizeSessionToken, parseSiteUrl, requestPreset, type PresetRequestInput } from './transport.js';

export type RunPresetCheckinInput = PresetRequestInput & {
  presetId: string;
  platform: string;
  refreshSession?: (rejectedToken: string) => Promise<string | null>;
  canSubmitClaim: () => Promise<boolean>;
};
export type VerificationState = 'verified' | 'unverified' | 'not_applicable';
export type PresetExecution = (CheckinRunResult | { kind: 'preset_pending'; message: string }) & {
  rewardKind?: CheckinPresetSummary['rewardKind'];
  verificationState?: VerificationState;
  refreshedBalance?: number;
  failureCode?: 'preset_mismatch';
};

/** Read status and send at most one daily claim if the preset recognizes it as claimable. */
export async function runPresetCheckin(input: RunPresetCheckinInput): Promise<PresetExecution> {
  const preset = findCheckinPreset(input.presetId, input.platform);
  if (!preset) return { kind: 'failed', message: '签到预设不存在或不适用于此站点平台' };

  const siteUrl = parseSiteUrl(input.site.url);
  if (!siteUrl) return { kind: 'failed', message: '签到站点地址无效' };

  const initialToken = normalizeSessionToken(input.accessToken);
  if (!initialToken) {
    return { kind: 'failed', message: '缺少有效的签到访问令牌' };
  }

  let token = initialToken;
  const metadata = { rewardKind: preset.rewardKind };
  let refreshed = false;
  const refresh = async () => {
    if (preset.automationMode === 'recognize_only' || refreshed || !input.refreshSession) return false;
    refreshed = true;
    const updated = normalizeSessionToken(await input.refreshSession(token));
    if (!updated) return false;
    token = updated;
    return true;
  };
  /** Read the current balance, using the same one-refresh budget as status. */
  const readCurrentBalance = async () => {
    try {
      const read = () => requestPreset(input, siteUrl, token, 'GET', '/api/v1/auth/me');
      let reply = await read();
      if (reply.refusal === 'auth' && await refresh()) reply = await read();
      if (reply.refusal || reply.status !== 200) return undefined;
      const body = reply.body as { code?: unknown; data?: { balance?: unknown } } | null;
      const amount = body?.data?.balance;
      const numeric = typeof amount === 'string' && amount.trim() ? Number(amount) : amount;
      return body?.code === 0 && typeof numeric === 'number' && Number.isFinite(numeric) ? numeric : undefined;
    } catch (error) {
      console.warn(`[checkin] 预设 ${preset.id} 的余额核验请求失败`, error instanceof Error ? error.name : typeof error);
      return undefined;
    }
  };
  const readStatus = () => requestPreset(input, siteUrl, token, 'GET', preset.statusPath);
  try {
    let reply = await readStatus();
    if (reply.refusal === 'auth' && await refresh()) reply = await readStatus();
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
    const baseline = preset.rewardKind === 'balance' ? status.balance ?? await readCurrentBalance() : undefined;
    if (!await input.canSubmitClaim()) {
      return { ...metadata, kind: 'preset_pending', message: '签到期间站点或账号设置已变更，请重试' };
    }
    // A submitted claim consumes the only POST even if its response is lost or rejected.
    const claim = await requestPreset(input, siteUrl, token, 'POST', preset.claimPath, status.claimBody).catch(() => null);
    if (claim?.refusal === 'blocked') return { ...metadata, kind: 'failed', message: '签到请求被防护拦截' };
    const outcome = claim && !claim.refusal ? preset.interpretClaim(claim) : undefined;
    if (!claim || claim.refusal === 'auth' || (claim.refusal === 'temporary_failure' && (claim.body === null || claim.status >= 500))
      || (claim.status >= 200 && claim.status < 300 && outcome?.kind !== 'claimed'
        && outcome?.kind !== 'already_claimed' && outcome?.kind !== 'manual_verification_required')) {
      if (claim?.refusal === 'auth') await refresh();
      const resolved = await readStatus();
      if (!resolved.refusal && preset.matchStatus(resolved)?.kind === 'claimed') {
        return { ...metadata, kind: 'already_claimed', message: checkinMessages.already_claimed };
      }
      return { ...metadata, kind: 'failed', message: '签到结果未能确认，未重复提交' };
    }
    if (!outcome) return { ...metadata, kind: 'failed', message: '签到请求失败' };
    if (outcome.kind !== 'claimed') return { ...outcome, rewardKind: preset.rewardKind };
    if (preset.rewardKind !== 'balance') {
      return { ...outcome, rewardKind: preset.rewardKind, verificationState: 'not_applicable' };
    }
    const refreshedBalance = await readCurrentBalance();
    const verificationState = baseline !== undefined && refreshedBalance !== undefined && refreshedBalance > baseline
      ? 'verified' : outcome.reward > 0 ? 'unverified' : 'not_applicable';
    return { ...outcome, rewardKind: preset.rewardKind, verificationState, refreshedBalance };
  } catch (error) {
    console.warn(`[checkin] 预设 ${preset.id} 的签到请求失败`, error instanceof Error ? error.name : typeof error);
    return { kind: 'failed', message: '签到请求失败' };
  }
}
