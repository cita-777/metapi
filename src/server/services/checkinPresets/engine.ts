import { checkinMessages, findCheckinPreset, type CheckinRunResult } from './catalogue.js';
import { normalizeSessionToken, parseSiteUrl, requestPreset, type PresetRequestInput } from './transport.js';

export type RunPresetCheckinInput = PresetRequestInput & { presetId: string; platform: string };

/** Read status and send at most one daily claim if the preset recognizes it as claimable. */
export async function runPresetCheckin(input: RunPresetCheckinInput): Promise<CheckinRunResult> {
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
    const claim = await requestPreset(input, siteUrl, token, 'POST', preset.claimPath);
    return preset.interpretClaim(claim);
  } catch {
    return { kind: 'failed', message: '签到请求失败' };
  }
}
