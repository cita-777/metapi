import { normalizePlatformAlias } from '../../../shared/platformIdentity.js';
import { buildForkPresets } from './forkPresets.js';
import { manualCheckinPresets } from './manualPresets.js';

export type CheckinReply = { status: number; body: unknown };
type NonClaimableStatus = 'claimed' | 'disabled' | 'not_eligible' | 'manual_verification_required';
export type CheckinStatusMatch = { kind: 'claimable' | NonClaimableStatus; balance?: number; manualWaiting?: false; claimBody?: Record<string, string> };

type CheckinRunOutcome = 'already_claimed' | Exclude<NonClaimableStatus, 'claimed'> | 'failed';
export type CheckinRunResult =
  | { kind: 'claimed'; message: string; reward: number; serverBalance?: number }
  | { kind: CheckinRunOutcome; message: string; reward?: never; serverBalance?: never };

export type CheckinPresetSummary = {
  id: string;
  label: string;
  platform: string;
  automationMode: 'automatic' | 'conditional' | 'recognize_only';
  rewardKind: 'balance' | 'points' | 'welfare' | 'expiring';
};

export type CheckinPresetDefinition = CheckinPresetSummary & {
  statusPath: `/${string}`;
  matchStatus: (reply: CheckinReply) => CheckinStatusMatch | null;
  evidence: string;
} & (
  | { automationMode: 'recognize_only'; claimPath?: never; interpretClaim?: never }
  | {
    automationMode: 'automatic' | 'conditional';
    claimPath: `/${string}`;
    interpretClaim: (reply: CheckinReply) => CheckinRunResult;
  }
);

export const checkinMessages = {
  claimed: '签到成功',
  already_claimed: '今日已签到',
  disabled: '站点未开启签到',
  not_eligible: '当前不符合签到条件',
  manual_verification_required: '人工签到：需要人工验证',
  claimMismatch: '签到响应与预设不匹配',
} as const;

/** Check whether the reply can contain a successful application response. */
export function isCheckinHttpSuccess(status: number): boolean {
  return Number.isInteger(status) && status >= 200 && status < 300;
}

/** Narrow a JSON value to a non-array object. */
function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/** Unwrap a successful Sub2API response. */
function successData(reply: CheckinReply): Record<string, unknown> | null {
  if (!isCheckinHttpSuccess(reply.status) || !isRecord(reply.body) || reply.body.code !== 0) {
    return null;
  }
  return isRecord(reply.body.data) ? reply.body.data : null;
}

/** Validate a finite, nonnegative reward or price. */
function isAmount(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0;
}

/** Validate an integral count in the Qingxiang status. */
function isCount(value: unknown): boolean {
  return isAmount(value) && Number.isSafeInteger(value);
}

/** Apply explicit vetoes only after a preset has recognized its complete status. */
function matchStatusGates(
  data: Record<string, unknown>,
  enabled: boolean,
  claimed: boolean,
): CheckinStatusMatch | null {
  // These optional flags are not contract fingerprints. A fork may add a gate,
  // but no preset can use one to bypass eligibility or human verification.
  const verificationFlags = ['verification_required', 'captcha_required', 'turnstile_required'];
  const eligibilityFlags = ['eligible', 'can_checkin', 'can_check_in'];
  if ([...verificationFlags, ...eligibilityFlags].some((key) => key in data && typeof data[key] !== 'boolean')) {
    return null;
  }
  if (!enabled) return { kind: 'disabled' };
  if (claimed) return { kind: 'claimed' };
  if (eligibilityFlags.some((key) => data[key] === false)) return { kind: 'not_eligible' };
  if (verificationFlags.some((key) => data[key] === true)) return { kind: 'manual_verification_required' };
  return { kind: 'claimable', ...(typeof data.balance === 'number' && Number.isFinite(data.balance) ? { balance: data.balance } : {}) };
}

/** Recognize the Qingxiang contract using its streak and makeup fields. */
function matchQingxiangStatus(reply: CheckinReply): CheckinStatusMatch | null {
  const data = successData(reply);
  // V02 baseline + public CheckInView bundle. The streak and makeup fields distinguish
  // Qingxiang from Linxi and PR #1531 at the same route; makeup never gates a daily claim.
  if (!data
    || typeof data.enabled !== 'boolean'
    || typeof data.checked_in_today !== 'boolean'
    || !isCount(data.current_streak)
    || !isAmount(data.today_reward)
    || !isAmount(data.base_reward)
    || !isAmount(data.streak_bonus_percent)
    || typeof data.makeup_enabled !== 'boolean'
    || !isCount(data.makeup_cards)
    || !isAmount(data.makeup_balance_cost)
    || !isCount(data.makeup_max_days)) {
    return null;
  }
  return matchStatusGates(data, data.enabled, data.checked_in_today);
}

/** Read a Qingxiang claim receipt without recording unrelated rewards or metadata. */
function interpretQingxiangClaim(reply: CheckinReply): CheckinRunResult {
  const data = successData(reply);
  if (data?.already_checked_in === true) {
    return { kind: 'already_claimed', message: checkinMessages.already_claimed };
  }
  if (!data
    || ('already_checked_in' in data && data.already_checked_in !== false)
    || !isAmount(data.reward_amount)) {
    return { kind: 'failed', message: checkinMessages.claimMismatch };
  }
  return {
    kind: 'claimed',
    message: checkinMessages.claimed,
    reward: data.reward_amount,
    ...(isAmount(data.balance_after) ? { serverBalance: data.balance_after } : {}),
  };
}

const shanghaiClock = new Intl.DateTimeFormat('en-GB', {
  timeZone: 'Asia/Shanghai', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23',
});

/** Recognize a timezone-qualified timestamp, not a date in the gateway's local zone. */
function isTimestamp(value: unknown): value is string {
  return typeof value === 'string'
    && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(value)
    && Number.isFinite(Date.parse(value));
}

/** Recognize the upstream Chatflows period; never derive a period from local time. */
function matchChatflowsStatus(reply: CheckinReply): CheckinStatusMatch | null {
  const data = successData(reply);
  if (!data
    || typeof data.period_key !== 'string' || !data.period_key.trim()
    || typeof data.can_checkin !== 'boolean'
    || typeof data.checked_in !== 'boolean'
    || !isAmount(data.amount)
    || !isTimestamp(data.next_reset_at)
    || shanghaiClock.format(Date.parse(data.next_reset_at)) !== '12:00:00'
    || data.timezone !== 'Asia/Shanghai'
    || data.reset_hour !== 12) {
    return null;
  }
  return matchStatusGates(data, true, data.checked_in);
}

/** Recognize the Pro redeem check-in contract without visiting regular redemption. */
function matchProStatus(reply: CheckinReply): CheckinStatusMatch | null {
  const data = successData(reply);
  if (!data
    || typeof data.enabled !== 'boolean'
    || typeof data.checked_in_today !== 'boolean'
    || !isAmount(data.reward_min)
    || !isAmount(data.reward_max)
    || data.reward_min > data.reward_max
    || ('reward_amount' in data && !isAmount(data.reward_amount))) {
    return null;
  }
  return matchStatusGates(data, data.enabled, data.checked_in_today);
}

/** Read the documented ChatflowsAI receipt or its period-specific duplicate. */
function interpretChatflowsClaim(reply: CheckinReply): CheckinRunResult {
  const conflict = conflictBody(reply);
  if (typeof conflict?.message === 'string' && conflict.message.startsWith('本轮已签到')) {
    return { kind: 'already_claimed', message: '本轮已签到' };
  }
  const amount = successData(reply)?.amount;
  return isAmount(amount)
    ? { kind: 'claimed', message: checkinMessages.claimed, reward: amount }
    : { kind: 'failed', message: checkinMessages.claimMismatch };
}

/** A conflict envelope alone is not evidence that a claim already happened. */
function conflictBody(reply: CheckinReply): Record<string, unknown> | null {
  return reply.status === 409 && isRecord(reply.body) && reply.body.code === 409 ? reply.body : null;
}

/** Read the documented Pro receipt or its exact duplicate reason. */
function interpretProClaim(reply: CheckinReply): CheckinRunResult {
  if (conflictBody(reply)?.reason === 'DAILY_CHECKIN_ALREADY_DONE') {
    return { kind: 'already_claimed', message: checkinMessages.already_claimed };
  }
  const data = successData(reply);
  if (!data || typeof data.message !== 'string' || !isAmount(data.reward_amount)
    || typeof data.new_balance !== 'number' || !Number.isFinite(data.new_balance)
    || !isTimestamp(data.checked_in_at)) {
    return { kind: 'failed', message: checkinMessages.claimMismatch };
  }
  return {
    kind: 'claimed', message: checkinMessages.claimed, reward: data.reward_amount, serverBalance: data.new_balance,
  };
}

function matchNativeStatus(reply: CheckinReply): CheckinStatusMatch | null {
  const data = successData(reply);
  if (!data || typeof data.day !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(data.day)
    || !Number.isFinite(Date.parse(data.day)) || typeof data.reason !== 'string') return null;
  if (data.reason === 'claimed' || data.reason === 'legacy_claimed') return { kind: 'claimed' };
  if (['account_on_hold', 'account_ineligible', 'migration_pending'].includes(data.reason)) {
    return { kind: 'not_eligible' };
  }
  if (data.reason !== 'available') return null;
  const status = matchStatusGates(data, true, false);
  return status?.kind === 'claimable' ? { ...status, claimBody: { day: data.day } } : status;
}

function interpretNativeClaim(reply: CheckinReply): CheckinRunResult {
  const data = successData(reply);
  if (!data || (data.reason !== 'claimed' && data.reason !== 'legacy_claimed')) {
    return { kind: 'failed', message: checkinMessages.claimMismatch };
  }
  const receipt = data.receipt;
  if (!isRecord(receipt) || typeof data.day !== 'string' || receipt.day !== data.day) {
    return { kind: 'failed', message: checkinMessages.claimMismatch };
  }
  const amount = typeof receipt.amount === 'string' && receipt.amount.trim() ? Number(receipt.amount) : receipt.amount;
  return isAmount(amount)
    ? { kind: 'claimed', message: checkinMessages.claimed, reward: amount }
    : { kind: 'failed', message: checkinMessages.claimMismatch };
}

export const checkinPresets: readonly CheckinPresetDefinition[] = [
  {
    id: 'sub2api-qingxiang-streak',
    label: '轻享 AI（连续签到）',
    platform: 'sub2api',
    evidence: 'Qingxiang 0.2.21 status and claim replies; CheckInView frontend contract.',
    automationMode: 'automatic',
    rewardKind: 'balance',
    statusPath: '/api/v1/check-in/status',
    matchStatus: matchQingxiangStatus,
    claimPath: '/api/v1/check-in',
    interpretClaim: interpretQingxiangClaim,
  },
  {
    id: 'sub2api-chatflows-period',
    label: 'ChatflowsAI（周期签到）',
    platform: 'sub2api',
    evidence: 'V01 supplied ChatflowsAI 0.2.18 period contract; modeled fixtures, not captured replies.',
    automationMode: 'automatic',
    rewardKind: 'balance',
    statusPath: '/api/checkin/status',
    matchStatus: matchChatflowsStatus,
    claimPath: '/api/checkin',
    interpretClaim: interpretChatflowsClaim,
  },
  {
    id: 'sub2api-pro-redeem',
    label: 'Sub2API Pro（每日签到）',
    platform: 'sub2api',
    evidence: 'V03 jiangmuran/sub2api_pro 05f7bee7a8ff46c545a3ce7dad17e16a736a27de contract; modeled fixtures.',
    automationMode: 'automatic',
    rewardKind: 'balance',
    statusPath: '/api/v1/redeem/checkin/status',
    matchStatus: matchProStatus,
    claimPath: '/api/v1/redeem/checkin',
    interpretClaim: interpretProClaim,
  },
  ...buildForkPresets({
    successData, conflictBody, isRecord, isAmount, isCount, isTimestamp, matchStatusGates, messages: checkinMessages,
  }),
  {
    id: 'sub2api-native-daily',
    label: 'Sub2API（内置每日签到）',
    platform: 'sub2api',
    evidence: 'PR #639 status and claim fixtures.',
    automationMode: 'automatic',
    rewardKind: 'balance',
    statusPath: '/api/v1/user/checkin',
    matchStatus: matchNativeStatus,
    claimPath: '/api/v1/user/checkin',
    interpretClaim: interpretNativeClaim,
  },
  ...manualCheckinPresets,
];

/** Find a catalogue entry, optionally requiring a compatible platform. */
export function findCheckinPreset(id: unknown, platform?: string): CheckinPresetDefinition | undefined {
  const family = platform === undefined ? undefined : normalizePlatformAlias(platform);
  return checkinPresets.find((preset) => preset.id === id && (family === undefined || preset.platform === family));
}
