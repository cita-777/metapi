import type { CheckinPresetDefinition, CheckinReply, CheckinRunResult, CheckinStatusMatch } from './catalogue.js';

type JsonObject = Record<string, unknown>;
type ForkPresetSupport = {
  successData: (reply: CheckinReply) => JsonObject | null;
  conflictBody: (reply: CheckinReply) => JsonObject | null;
  isRecord: (value: unknown) => value is JsonObject;
  isAmount: (value: unknown) => value is number;
  isCount: (value: unknown) => boolean;
  isTimestamp: (value: unknown) => value is string;
  matchStatusGates: (data: JsonObject, enabled: boolean, claimed: boolean) => CheckinStatusMatch | null;
  messages: Record<'claimed' | 'already_claimed' | 'claimMismatch', string>;
};

const DAY_MS = 24 * 60 * 60 * 1000;
const TOKENSTATION_UTC_OFFSET_MS = 8 * 60 * 60 * 1000;

function isDate(value: unknown): value is string {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const instant = new Date(`${value}T00:00:00Z`);
  return Number.isFinite(instant.valueOf()) && instant.toISOString().slice(0, 10) === value;
}

function isBalance(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value);
}

/** Register the pinned fork contracts using the same envelope and veto rules as the base presets. */
export function buildForkPresets({
  successData, conflictBody, isRecord, isAmount, isCount, isTimestamp, matchStatusGates, messages,
}: ForkPresetSupport): readonly CheckinPresetDefinition[] {
  const duplicate: CheckinRunResult = { kind: 'already_claimed', message: messages.already_claimed };
  const mismatch: CheckinRunResult = { kind: 'failed', message: messages.claimMismatch };

  function claimed(reward: number, serverBalance?: number): CheckinRunResult {
    return {
      kind: 'claimed', message: messages.claimed, reward,
      ...(serverBalance === undefined ? {} : { serverBalance }),
    };
  }

  function isDomenRecord(value: unknown): value is JsonObject & { reward: number } {
    return isRecord(value) && isCount(value.id) && isDate(value.date)
      && isAmount(value.reward) && isTimestamp(value.created_at);
  }

  function matchDomenStatus(reply: CheckinReply): CheckinStatusMatch | null {
    const data = successData(reply);
    if (!data || !isRecord(data.config) || typeof data.config.enabled !== 'boolean'
      || typeof data.checked_today !== 'boolean' || !isAmount(data.today_reward) || !isAmount(data.total_reward)
      || !Array.isArray(data.recent_checkins) || !data.recent_checkins.every(isDomenRecord)
      || !isDate(data.server_date) || typeof data.server_timezone !== 'string' || !data.server_timezone.trim()
      || 'seconds_until_reset' in data || 'streak_bonus_days' in data) return null;
    return matchStatusGates(data, data.config.enabled, data.checked_today);
  }

  function interpretDomenClaim(reply: CheckinReply): CheckinRunResult {
    const data = successData(reply);
    if (!data || typeof data.already_checked !== 'boolean' || !isDomenRecord(data.record)
      || !isBalance(data.new_balance)) return mismatch;
    return data.already_checked ? duplicate : claimed(data.record.reward, data.new_balance);
  }

  function isTokenstationReceipt(value: unknown): value is JsonObject & {
    reward_amount: number; balance_after: number; claimed_at: string;
  } {
    return isRecord(value) && isAmount(value.reward_amount) && isBalance(value.balance_after)
      && isTimestamp(value.claimed_at);
  }

  function matchTokenstationStatus(reply: CheckinReply): CheckinStatusMatch | null {
    const data = successData(reply);
    if (!data || (data.state !== 'disabled' && data.state !== 'upcoming' && data.state !== 'active' && data.state !== 'ended')
      || data.active !== (data.state === 'active') || typeof data.claimed_today !== 'boolean'
      || !isAmount(data.reward_amount) || !isDate(data.check_in_date) || !isTimestamp(data.next_reset_at)
      || (data.start_at !== null && !isTimestamp(data.start_at))
      || (data.end_at !== null && !isTimestamp(data.end_at))) return null;

    // Both the day and reset come from the upstream snapshot, not the gateway clock.
    const dayStart = Date.parse(`${data.check_in_date}T00:00:00+08:00`);
    const nextReset = dayStart + DAY_MS;
    if (Date.parse(data.next_reset_at) !== nextReset) return null;
    const start = data.start_at === null ? null : Date.parse(data.start_at);
    const end = data.end_at === null ? null : Date.parse(data.end_at);
    if (end !== null && (start === null || start >= end)) return null;
    if (data.state !== 'disabled') {
      if (start === null || end === null || data.reward_amount <= 0) return null;
      if (data.state === 'active' && (start >= nextReset || end <= dayStart)) return null;
    }

    if (data.claimed_today) {
      if (!data.active || !isTokenstationReceipt(data.claim)
        || tokenstationDate(data.claim.claimed_at) !== data.check_in_date) return null;
    } else if ('claim' in data) return null;

    // Do not let a date, amount, or added eligibility flag override inactivity.
    const status = matchStatusGates(data, data.state !== 'disabled', data.claimed_today);
    return status && (data.state === 'upcoming' || data.state === 'ended') ? { kind: 'not_eligible' } : status;
  }

  function tokenstationDate(timestamp: string): string {
    return new Date(Date.parse(timestamp) + TOKENSTATION_UTC_OFFSET_MS).toISOString().slice(0, 10);
  }

  function interpretTokenstationClaim(reply: CheckinReply): CheckinRunResult {
    const reason = conflictBody(reply)?.reason;
    if (reason === 'DAILY_CHECK_IN_ALREADY_CLAIMED') return duplicate;
    if (reason === 'DAILY_CHECK_IN_INACTIVE') return { kind: 'not_eligible', message: '签到活动当前未开放' };
    const data = successData(reply);
    return isTokenstationReceipt(data) && isDate(data.check_in_date)
      && tokenstationDate(data.claimed_at) === data.check_in_date
      ? claimed(data.reward_amount, data.balance_after) : mismatch;
  }

  function matchRulanupStatus(reply: CheckinReply): CheckinStatusMatch | null {
    const data = successData(reply);
    // The actual route registration is /api/v1/checkin/status, not /user/ as in the handler comment.
    // The pinned handler's sparse disabled reply deliberately does not auto-detect.
    if (!data || typeof data.enabled !== 'boolean' || typeof data.checked_in !== 'boolean'
      || !isAmount(data.amount) || !isAmount(data.min_amount) || !isAmount(data.max_amount)
      || data.min_amount > data.max_amount || 'luck_enabled' in data || 'bonus_available' in data
      || 'daily_claimed' in data || 'daily_available' in data) return null;
    return matchStatusGates(data, data.enabled, data.checked_in);
  }

  function interpretRulanupClaim(reply: CheckinReply): CheckinRunResult {
    if (conflictBody(reply)?.message === 'Already checked in today') return duplicate;
    const data = successData(reply);
    return data && isAmount(data.amount) && typeof data.message === 'string' && isTimestamp(data.timestamp)
      ? claimed(data.amount) : mismatch;
  }

  function matchGaotkStatus(reply: CheckinReply): CheckinStatusMatch | null {
    const data = successData(reply);
    if (!data || typeof data.enabled !== 'boolean' || typeof data.today_checked_in !== 'boolean'
      || !isAmount(data.today_amount) || !isCount(data.streak_days) || !isAmount(data.min_amount)
      || !isAmount(data.max_amount) || data.min_amount > data.max_amount || !isAmount(data.streak_bonus_amount)
      || data.streak_bonus_days !== 7 || !isCount(data.total_checkin_count) || !isAmount(data.total_awarded_amount)
      || !Array.isArray(data.month_records) || !data.month_records.every((day: unknown) =>
        isRecord(day) && isDate(day.date) && isAmount(day.amount) && isCount(day.streak_days))
      || 'seconds_until_reset' in data || 'config' in data) return null;
    return matchStatusGates(data, data.enabled, data.today_checked_in);
  }

  function interpretGaotkClaim(reply: CheckinReply): CheckinRunResult {
    if (conflictBody(reply)?.reason === 'CHECKIN_ALREADY_DONE') return duplicate;
    const data = successData(reply);
    if (!data || !isAmount(data.amount_awarded) || !isAmount(data.base_amount)
      || typeof data.streak_bonus_applied !== 'boolean' || !isAmount(data.streak_bonus_amount)
      || !isCount(data.streak_days) || !isBalance(data.new_balance)) return mismatch;
    // The ordinary daily credit already includes the server-applied streak bonus.
    return claimed(data.amount_awarded, data.new_balance);
  }

  function isHvjavaRecord(value: unknown): value is JsonObject & { reward: number; balance_after: number } {
    return isRecord(value) && isCount(value.id) && isCount(value.user_id) && isTimestamp(value.checkin_date)
      && isAmount(value.reward) && isBalance(value.balance_after) && isTimestamp(value.created_at);
  }

  function hvjavaData(reply: CheckinReply): JsonObject | null {
    const data = successData(reply);
    // The fork defaults to 10–29 but reads integer min/max from settings. The database owns the day.
    if (!data || typeof data.checked_in_today !== 'boolean' || !isAmount(data.min_reward)
      || !isAmount(data.max_reward) || !isCount(data.min_reward) || !isCount(data.max_reward)
      || data.min_reward > data.max_reward || data.max_reward > 1_000_000
      || ('reward' in data && !isAmount(data.reward)) || ('balance_after' in data && !isBalance(data.balance_after))
      || ('today' in data && !isHvjavaRecord(data.today))
      || ('today' in data && !data.checked_in_today)
      || 'recharge_eligible' in data || 'reward_validity_days' in data) return null;
    return data;
  }

  function matchHvjavaStatus(reply: CheckinReply): CheckinStatusMatch | null {
    const data = hvjavaData(reply);
    // The pinned DTO has no enable flag; a look-alike that has one is not this contract.
    return data && !('enabled' in data) ? matchStatusGates(data, true, data.checked_in_today === true) : null;
  }

  function interpretHvjavaClaim(reply: CheckinReply): CheckinRunResult {
    if (conflictBody(reply)?.reason === 'DAILY_CHECKIN_ALREADY_DONE') return duplicate;
    const data = hvjavaData(reply);
    if (data?.checked_in_today !== true || !isHvjavaRecord(data.today)
      || (data.reward ?? 0) !== data.today.reward || (data.balance_after ?? 0) !== data.today.balance_after) return mismatch;
    // The top-level fields omit zero in Go, but the dated record always carries both.
    return claimed(data.today.reward, data.today.balance_after);
  }

  return [
    {
      id: 'sub2api-domen-user', label: 'DomenLee（每日签到）', platform: 'sub2api',
      evidence: 'V06 DomenLee/gptplusch-sub2api@60fb9db7e5c60eeaa4b7d49a2991aceeba8efa53',
      automationMode: 'automatic', rewardKind: 'balance',
      statusPath: '/api/v1/user/checkin', matchStatus: matchDomenStatus,
      claimPath: '/api/v1/user/checkin', interpretClaim: interpretDomenClaim,
    },
    {
      id: 'sub2api-tokenstation-activity', label: 'Tokenstation（限时签到）', platform: 'sub2api',
      evidence: 'V08 lingchaojie/tokenstation3@bb7ad87fabd051704f57d077097140c6d7c3d12e',
      automationMode: 'automatic', rewardKind: 'expiring',
      statusPath: '/api/v1/user/check-in/status', matchStatus: matchTokenstationStatus,
      claimPath: '/api/v1/user/check-in/claim', interpretClaim: interpretTokenstationClaim,
    },
    {
      id: 'sub2api-rulanup-checkin', label: 'rulanup（随机签到奖励）', platform: 'sub2api',
      evidence: 'V10 rulanup/sub2api@40d72930a27a50a96b4f31182f703b41a8f59bbe',
      automationMode: 'automatic', rewardKind: 'balance',
      statusPath: '/api/v1/checkin/status', matchStatus: matchRulanupStatus,
      claimPath: '/api/v1/checkin', interpretClaim: interpretRulanupClaim,
    },
    {
      id: 'sub2api-gaotk-streak', label: 'gaotk（连续签到）', platform: 'sub2api',
      evidence: 'V12 OmMaBaMiHong/gaotk@f61e2edceea751a648029f2e48b1e8a8e096583d',
      automationMode: 'automatic', rewardKind: 'balance',
      statusPath: '/api/v1/user/checkin', matchStatus: matchGaotkStatus,
      claimPath: '/api/v1/user/checkin', interpretClaim: interpretGaotkClaim,
    },
    {
      id: 'sub2api-hvjava-daily', label: 'hvjava（每日签到）', platform: 'sub2api',
      evidence: 'V13 hvjavadevelop-ops/sub2api@0168f50c500d1563229b747d98d24ca1e4816dc0',
      automationMode: 'automatic', rewardKind: 'balance',
      statusPath: '/api/v1/user/daily-checkin', matchStatus: matchHvjavaStatus,
      claimPath: '/api/v1/user/daily-checkin', interpretClaim: interpretHvjavaClaim,
    },
  ];
}
