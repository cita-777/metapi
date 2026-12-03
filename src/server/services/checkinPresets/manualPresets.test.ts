import { expect, it } from 'vitest';
import { manualCheckinPresets } from './manualPresets.js';

// Modeled from the pinned V04/V05/V07/V11 status DTOs, not captured responses.
const day = '2026-12-02';
const nextReset = '2026-12-03T00:00:00+08:00';
const manualStatusFixtures = [
  {
    id: 'sub2api-aboutnb-normal', path: '/api/v1/user/checkin/status', rewardKind: 'balance',
    data: {
      enabled: true, normal_enabled: true, lucky_enabled: true, eligible: true, can_check_in: true,
      business_date: day, timezone: 'Asia/Shanghai', checked_in_today: false, turnstile_enabled: false,
      next_reset_at: nextReset,
    },
    changes: { turnstile_enabled: true }, malformed: { lucky_enabled: 'true' },
  },
  {
    id: 'sub2api-minikites-daily', path: '/api/v1/user/daily-checkin', rewardKind: 'expiring',
    data: {
      enabled: true, ads_enabled: false, checked_in_today: false, today_reward: 0,
      reward_validity_days: 7, recharge_window_days: 30, recharge_eligible: true,
      checkin_date: day, next_available_at: nextReset, exhausted_today: false,
    },
    changes: { checked_in_today: true, today_reward: 2 }, malformed: { reward_validity_days: '7' },
  },
  {
    id: 'sub2api-hiyo-daily-bonus', path: '/api/v1/checkin', rewardKind: 'balance',
    data: {
      enabled: true, amount_min: 1, amount_max: 2, daily_claimed: false, daily_available: true,
      bonus_available: 1, bonus_earned_today: 1, bonus_claimed_today: 0, spend_per_extra: 10,
      today_spend: 10, spend_to_next_bonus: 10, can_claim: true, next_reset_at: nextReset,
      min_tokens: 100, today_tokens: 120, tokens_met: true,
    },
    // Still recognizes the family even if only the bonus is available.
    changes: { daily_claimed: true, daily_available: false }, malformed: { bonus_available: false },
  },
  {
    id: 'sub2api-youdao-state', path: '/api/v1/user/checkin', rewardKind: 'balance',
    data: {
      enabled: true, status: 'available', today: day, seconds_until_reset: 3600, registered_month: '2026-12',
      needs_captcha: false, needs_email: false, today_amount: null,
      stats: { total_days: 0, total_amount: 0, streak: 0 }, month: '2026-12', month_amount: 0, records: [],
    },
    changes: { needs_email: true }, malformed: { needs_captcha: 'false' },
  },
];

it.each(manualStatusFixtures)('$id recognizes its status without any claim operation', (fixture) => {
  const preset = manualCheckinPresets.find(({ id }) => id === fixture.id);
  expect(preset).toMatchObject({
    automationMode: 'recognize_only', statusPath: fixture.path, rewardKind: fixture.rewardKind,
  });
  expect(preset).not.toHaveProperty('claimPath');
  expect(preset).not.toHaveProperty('interpretClaim');
  for (const changes of [{}, fixture.changes]) {
    expect(preset?.matchStatus({
      status: 200, body: { code: 0, data: { ...fixture.data, ...changes, user: { email: 'private@example.invalid' } } },
    })).toMatchObject({ kind: 'manual_verification_required' });
  }
});

it.each(manualStatusFixtures)('$id rejects malformed data and non-success responses', (fixture) => {
  const preset = manualCheckinPresets.find(({ id }) => id === fixture.id)!;
  for (const reply of [
    { status: 200, body: { code: 0, data: { ...fixture.data, ...fixture.malformed } } },
    { status: 200, body: { code: 0, data: { enabled: false } } },
    { status: 200, body: { code: '0', data: fixture.data } },
    { status: 200, body: '<!doctype html><html>Check-in</html>' },
    { status: 401, body: { code: 401, message: 'User not authenticated' } },
    { status: 403, body: { code: 0, data: fixture.data } },
  ]) expect(preset.matchStatus(reply)).toBeNull();
});

it.each([
  ['sub2api-minikites-daily', { checked_in_today: false, min_reward: 10, max_reward: 29 }],
  ['sub2api-youdao-state', {
    config: { enabled: true }, checked_today: false, today_reward: 0, total_reward: 0,
    recent_checkins: [], server_date: day, server_timezone: 'Asia/Shanghai',
  }],
  ['sub2api-youdao-state', {
    enabled: true, today_checked_in: false, today_amount: 0, streak_days: 0, min_amount: 1, max_amount: 2,
    streak_bonus_amount: 2, streak_bonus_days: 7, month_records: [], total_checkin_count: 0, total_awarded_amount: 0,
  }],
  ['sub2api-youdao-state', { enabled: true, status: 'unavailable' }],
])('%s does not recognize a sibling or sparse response', (id, data) => {
  const preset = manualCheckinPresets.find((item) => item.id === id)!;
  expect(preset.matchStatus({ status: 200, body: { code: 0, data } })).toBeNull();
});

it.each([
  { daily_claimed: false, daily_available: true, bonus_available: 0, can_claim: true, waiting: true },
  { daily_claimed: true, daily_available: false, bonus_available: 1, can_claim: true, waiting: true },
  { daily_claimed: true, daily_available: false, bonus_available: 0, can_claim: false, waiting: false },
])('Hiyo respects daily and bonus claim availability: $waiting', ({ waiting, ...changes }) => {
  const fixture = manualStatusFixtures.find((row) => row.id === 'sub2api-hiyo-daily-bonus')!;
  const preset = manualCheckinPresets.find((row) => row.id === fixture.id)!;
  const result = preset.matchStatus({ status: 200, body: { code: 0, data: { ...fixture.data, ...changes } } });
  expect(result).toMatchObject({ kind: 'manual_verification_required' });
  expect(result && 'manualWaiting' in result ? result.manualWaiting : true).toBe(waiting);
});
