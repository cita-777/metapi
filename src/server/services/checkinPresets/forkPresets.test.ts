import { describe, expect, it } from 'vitest';
import { listCheckinPresets, matchCheckinStatus, type CheckinReply } from './index.js';

// Modeled from the pinned V06/V08/V10/V12/V13 contracts, not live replies.
const domen = {
  id: 'sub2api-domen-user',
  data: {
    config: { enabled: true }, checked_today: false, today_reward: 0, total_reward: 0,
    recent_checkins: [], server_date: '2026-12-01', server_timezone: 'Asia/Shanghai',
  },
  claimed: {
    checked_today: true, today_reward: 2, total_reward: 2,
    recent_checkins: [{ id: 1, date: '2026-12-01', reward: 2, created_at: '2026-12-01T08:10:00+08:00' }],
  },
  disabled: { config: { enabled: false } },
  rewardKind: 'balance',
};
const tokenstation = {
  id: 'sub2api-tokenstation-activity',
  data: {
    state: 'active', active: true, claimed_today: false, reward_amount: 1.5,
    start_at: '2026-11-28T00:00:00+08:00', end_at: '2026-12-06T00:00:00+08:00',
    check_in_date: '2026-12-01', next_reset_at: '2026-12-02T00:00:00+08:00',
  },
  claimed: {
    claimed_today: true,
    claim: { reward_amount: 1.5, balance_after: 3, claimed_at: '2026-12-01T12:00:00+08:00' },
  },
  disabled: { state: 'disabled', active: false, start_at: null, end_at: null },
  rewardKind: 'expiring',
};
const rulanup = {
  id: 'sub2api-rulanup-checkin',
  data: { enabled: true, checked_in: false, amount: 0, min_amount: 0.5, max_amount: 1.25 },
  claimed: { checked_in: true, amount: 1.125 },
  disabled: null,
  rewardKind: 'balance',
};
const gaotk = {
  id: 'sub2api-gaotk-streak',
  data: {
    enabled: true, today_checked_in: false, today_amount: 0, streak_days: 0,
    min_amount: 1, max_amount: 3, streak_bonus_amount: 5, streak_bonus_days: 7,
    month_records: [], total_checkin_count: 0, total_awarded_amount: 0,
  },
  claimed: {
    today_checked_in: true, today_amount: 7, streak_days: 7, total_awarded_amount: 16,
    month_records: [{ date: '2026-12-01', amount: 7, streak_days: 7 }], total_checkin_count: 7,
  },
  disabled: { enabled: false },
  rewardKind: 'balance',
};
const hvjava = {
  id: 'sub2api-hvjava-daily',
  data: { checked_in_today: false, min_reward: 10, max_reward: 29 },
  claimed: {
    checked_in_today: true, reward: 21, balance_after: 50,
    today: { id: 1, user_id: 2, checkin_date: '2026-12-01T00:00:00Z', reward: 21, balance_after: 50, created_at: '2026-11-30T20:30:00Z' },
  },
  disabled: null,
  rewardKind: 'balance',
};

const fixtures = [domen, tokenstation, rulanup, gaotk, hvjava];

function success(data: unknown): CheckinReply {
  return { status: 200, body: { code: 0, data } };
}

describe.each(fixtures)('$id', ({ id, data, claimed, disabled, rewardKind }) => {
  it('is an automatic preset for the advertised reward kind', () => {
    expect(listCheckinPresets()).toContainEqual({
      id, label: expect.stringMatching(/[\u4e00-\u9fff]/), platform: 'sub2api', automationMode: 'automatic', rewardKind,
    });
  });

  it('distinguishes claimable and completed replies, without exposing receipt fields', () => {
    expect(matchCheckinStatus(id, success(data))).toEqual({ kind: 'claimable' });
    expect(matchCheckinStatus(id, success({ ...data, ...claimed }))).toEqual({ kind: 'claimed' });
  });

  if (disabled) {
    it('recognizes a complete disabled reply', () => {
      expect(matchCheckinStatus(id, success({ ...data, ...disabled }))).toEqual({ kind: 'disabled' });
    });
  }

  it('rejects missing or mistyped discriminators', () => {
    for (const field of Object.keys(data)) {
      const incomplete: Record<string, unknown> = { ...data };
      delete incomplete[field];
      expect(matchCheckinStatus(id, success(incomplete)), `missing ${field}`).toBeNull();
      expect(matchCheckinStatus(id, success({ ...data, [field]: {} })), `invalid ${field}`).toBeNull();
    }
  });

  it('fails closed on auth, HTML, application errors, and sparse disabled replies', () => {
    for (const reply of [
      { status: 200, body: '<html>SPA</html>' },
      { status: 403, body: { errors: [{ code: 1010 }] } },
      { status: 401, body: { code: 'UNAUTHORIZED' } },
      { ...success(data), status: 401 },
      { status: 200, body: { code: '0', data } },
      { status: 200, body: { code: 1, data } },
      success([data]),
      success({ enabled: false }),
    ]) {
      expect(matchCheckinStatus(id, reply)).toBeNull();
    }
  });

  it('requires manual verification or skips ineligibility when an explicit gate is present', () => {
    for (const field of ['turnstile_required', 'captcha_required', 'verification_required']) {
      expect(matchCheckinStatus(id, success({ ...data, [field]: true }))).toEqual({ kind: 'manual_verification_required' });
      expect(matchCheckinStatus(id, success({ ...data, [field]: 'true' }))).toBeNull();
    }
    expect(matchCheckinStatus(id, success({ ...data, eligible: false }))).toEqual({ kind: 'not_eligible' });
  });
});

it.each([
  ['upcoming', '2026-12-03T00:00:00Z', '2026-12-10T00:00:00Z'],
  ['ended', '2026-11-15T00:00:00Z', '2026-11-22T00:00:00Z'],
])('does not offer a tokenstation claim for an %s activity', (state, start_at, end_at) => {
  expect(matchCheckinStatus(tokenstation.id, success({
    ...tokenstation.data, state, active: false, start_at, end_at,
  }))).toEqual({ kind: 'not_eligible' });
});

it.each([
  { state: 'ended' }, { state: 'unknown' }, { active: false }, { start_at: null },
  { start_at: '2026-12-07T00:00:00Z' }, { next_reset_at: '2026-12-03T00:00:00+08:00' },
  { claimed_today: true }, { claim: { reward_amount: 1.5 } },
])('rejects contradictory tokenstation metadata: %j', (patch) => {
  expect(matchCheckinStatus(tokenstation.id, success({ ...tokenstation.data, ...patch }))).toBeNull();
});

it('recognizes a configured hvjava reward range without deriving its database day', () => {
  expect(matchCheckinStatus(hvjava.id, success({ ...hvjava.data, min_reward: 45, max_reward: 60 })))
    .toEqual({ kind: 'claimable' });
  expect(matchCheckinStatus(hvjava.id, success({ ...hvjava.data, ...hvjava.claimed, min_reward: 45, max_reward: 60 })))
    .toEqual({ kind: 'claimed' });
});

it.each(fixtures)('matches the $id reply against only its own preset', ({ id, data }) => {
  expect(listCheckinPresets()
    .filter((preset) => matchCheckinStatus(preset.id, success(data)))
    .map((preset) => preset.id)).toEqual([id]);
});

// Modeled look-alikes on shared status URLs. Run all shipped matchers, not just the nearest one.
it.each([
  ['Linxi', { enabled: true, checked_in_today: false, turnstile_required: true, check_in_date: '2026-12-01' }],
  ['PR #1531', {
    enabled: true, checked_in_today: false, current_streak: 4, check_in_date: '2026-12-01',
    reward_type: 'balance', reward_amount: 2, history_visible: true, total_checkins: 4,
  }],
  ['FreeAPI', { enabled: true, checked_in_today: false, min_amount: 0.5, max_amount: 1.5 }],
  ['PR #848', { enabled: true, checked_in_today: false }],
  ['DaiGua', { enabled: true, checked_in_today: false, can_checkin: true, luck_enabled: true }],
])('does not match the unshipped %s status contract', (_variant, data) => {
  expect(listCheckinPresets().filter((preset) => matchCheckinStatus(preset.id, success(data)))).toEqual([]);
});

it.each([
  ['youdaowudao', {
    enabled: true, status: 'available', today: '2026-12-01', seconds_until_reset: 3600, needs_captcha: true,
    needs_email: false, today_amount: 0, stats: { total_days: 0, total_amount: 0, streak: 0 },
    month: '2026-12', month_amount: 0, records: [],
  }],
  ['minikites', {
    enabled: true, ads_enabled: false, checked_in_today: false, today_reward: 0, reward_validity_days: 7,
    recharge_window_days: 7, recharge_eligible: true, checkin_date: '2026-12-01',
    next_available_at: '2026-12-02T00:00:00+08:00', exhausted_today: false,
  }],
])('never picks an automatic preset for the manual %s contract at a shared status URL', (_variant, data) => {
  expect(listCheckinPresets()
    .filter((preset) => preset.automationMode === 'automatic' && matchCheckinStatus(preset.id, success(data))))
    .toEqual([]);
});
