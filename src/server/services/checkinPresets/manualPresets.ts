import type { CheckinPresetDefinition, CheckinReply, CheckinStatusMatch } from './catalogue.js';

type RecordValue = Record<string, unknown>;
type ManualPresetDefinition = Extract<CheckinPresetDefinition, { automationMode: 'recognize_only' }>;

function isRecord(value: unknown): value is RecordValue {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function successData({ status, body }: CheckinReply): RecordValue | null {
  if (!Number.isInteger(status) || status < 200 || status >= 300 || !isRecord(body) || body.code !== 0) return null;
  return isRecord(body.data) ? body.data : null;
}

function isAmount(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0;
}

function isCount(value: unknown): boolean {
  return isAmount(value) && Number.isSafeInteger(value);
}

function isDate(value: unknown): boolean {
  return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(value);
}

function isTimestamp(value: unknown): boolean {
  return typeof value === 'string'
    && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(value)
    && Number.isFinite(Date.parse(value));
}

// All recognised responses stay manual. A valid status never authorizes a claim for these families.
function manualStatus(matches: (data: RecordValue) => boolean, waiting: (data: RecordValue) => boolean) {
  return (reply: CheckinReply): CheckinStatusMatch | null => {
    const data = successData(reply);
    if (!data || !matches(data)) return null;
    return waiting(data) ? { kind: 'manual_verification_required' }
      : { kind: 'manual_verification_required', manualWaiting: false };
  };
}

const matchAboutnbStatus = manualStatus((data) => (
  typeof data.enabled === 'boolean'
  && typeof data.normal_enabled === 'boolean'
  && typeof data.lucky_enabled === 'boolean'
  && typeof data.eligible === 'boolean'
  && typeof data.can_check_in === 'boolean'
  && typeof data.checked_in_today === 'boolean'
  && typeof data.turnstile_enabled === 'boolean'
  && typeof data.timezone === 'string' && !!data.timezone.trim()
  && isDate(data.business_date)
  && isTimestamp(data.next_reset_at)
), (data) => !!data.enabled && !!data.normal_enabled && !!data.eligible && !!data.can_check_in && !data.checked_in_today);

const matchMinikitesStatus = manualStatus((data) => (
  typeof data.enabled === 'boolean'
  && typeof data.ads_enabled === 'boolean'
  && typeof data.checked_in_today === 'boolean'
  && typeof data.recharge_eligible === 'boolean'
  && typeof data.exhausted_today === 'boolean'
  && isAmount(data.today_reward)
  && isCount(data.reward_validity_days)
  && isCount(data.recharge_window_days)
  && isDate(data.checkin_date)
  && isTimestamp(data.next_available_at)
), (data) => !!data.enabled && !!data.recharge_eligible && !data.exhausted_today && !data.checked_in_today);

const matchHiyoStatus = manualStatus((data) => (
  typeof data.enabled === 'boolean'
  && typeof data.daily_claimed === 'boolean'
  && typeof data.daily_available === 'boolean'
  && typeof data.can_claim === 'boolean'
  && typeof data.tokens_met === 'boolean'
  && isAmount(data.amount_min) && isAmount(data.amount_max) && data.amount_min <= data.amount_max
  && isCount(data.bonus_available)
  && isCount(data.bonus_earned_today)
  && isCount(data.bonus_claimed_today)
  && isAmount(data.spend_per_extra)
  && isAmount(data.today_spend)
  && isAmount(data.spend_to_next_bonus)
  && typeof data.min_tokens === 'number' && Number.isSafeInteger(data.min_tokens)
  && isCount(data.today_tokens)
  && (isTimestamp(data.next_reset_at) || (!data.enabled && data.next_reset_at === ''))
), (data) => !!data.enabled && !!data.daily_available && !!data.tokens_met && !data.daily_claimed);

const youdaoStates = new Set(['available', 'done', 'too_new', 'bind_email', 'unavailable']);
const matchYoudaoStatus = manualStatus((data) => (
  data.enabled === true
  && typeof data.status === 'string' && youdaoStates.has(data.status)
  && isDate(data.today)
  && isCount(data.seconds_until_reset)
  && typeof data.needs_captcha === 'boolean'
  && typeof data.needs_email === 'boolean'
  && (data.today_amount === null || isAmount(data.today_amount))
  && isRecord(data.stats) && isCount(data.stats.total_days) && isAmount(data.stats.total_amount) && isCount(data.stats.streak)
  && typeof data.month === 'string' && /^\d{4}-\d{2}$/.test(data.month)
  && isAmount(data.month_amount)
  && Array.isArray(data.records)
), (data) => data.status === 'available' || data.status === 'bind_email');

export const manualCheckinPresets: readonly ManualPresetDefinition[] = [
  {
    id: 'sub2api-aboutnb-normal',
    label: 'aboutnb（普通／幸运签到）',
    platform: 'sub2api',
    automationMode: 'recognize_only',
    rewardKind: 'balance',
    statusPath: '/api/v1/user/checkin/status',
    matchStatus: matchAboutnbStatus,
    evidence: 'V04 aboutnb/sub2api be74073b8e442edeade26b115d55ada7e105f229 status DTO.',
  },
  {
    id: 'sub2api-minikites-daily',
    label: 'minikites（充值资格签到）',
    platform: 'sub2api',
    automationMode: 'recognize_only',
    rewardKind: 'expiring',
    statusPath: '/api/v1/user/daily-checkin',
    matchStatus: matchMinikitesStatus,
    evidence: 'V05 minikites8/sub2api 9206885ddef51fe971bf55d51977dfb082aa1fcf public status DTO.',
  },
  {
    id: 'sub2api-hiyo-daily-bonus',
    label: 'APIs-Gateway / Hiyo（每日与额外签到）',
    platform: 'sub2api',
    automationMode: 'recognize_only',
    rewardKind: 'balance',
    statusPath: '/api/v1/checkin',
    matchStatus: matchHiyoStatus,
    evidence: 'V07 APIs-Gateway/sub2api 891d2165eb359717c89ef4e5d1cf3cef7af62c17 status DTO; Hiyo frontend uses the same contract family.',
  },
  {
    id: 'sub2api-youdao-state',
    label: 'youdaowudao（验证状态签到）',
    platform: 'sub2api',
    automationMode: 'recognize_only',
    rewardKind: 'balance',
    statusPath: '/api/v1/user/checkin',
    matchStatus: matchYoudaoStatus,
    evidence: 'V11 youdaowudao/sub2api 970b0e722cbd263fb3f602c93649d18de955fd56 enabled-state DTO.',
  },
];
