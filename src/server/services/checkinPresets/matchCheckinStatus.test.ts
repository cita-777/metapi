import { describe, expect, it } from 'vitest';
import { listCheckinPresets, type CheckinReply } from './index.js';
import { findCheckinPreset } from './catalogue.js';

const presetId = 'sub2api-qingxiang-streak';

// Sanitized V02 baseline and the fields consumed by the public CheckInView bundle.
const claimableStatus = {
  enabled: true,
  checked_in_today: false,
  current_streak: 3,
  today_reward: 5.75,
  base_reward: 5,
  streak_bonus_percent: 5,
  check_in_date: '2026-12-01',
  balance: 65.75,
  makeup_enabled: true,
  makeup_cards: 0,
  makeup_balance_cost: 10,
  makeup_max_days: 7,
};

it('recognizes the Qingxiang streak and makeup status as claimable without exposing upstream fields', () => {
  expect(findCheckinPreset(presetId)!.matchStatus({
    status: 200,
    body: { code: 0, message: 'upstream-only message', data: claimableStatus },
  })).toEqual({ kind: 'claimable', balance: 65.75 });
});

it.each([
  ['already claimed', { checked_in_today: true, balance: 71.5 }, 'claimed'],
  ['disabled', { enabled: false, makeup_enabled: false }, 'disabled'],
  ['verification required', { turnstile_required: true }, 'manual_verification_required'],
  ['ineligible', { eligible: false }, 'not_eligible'],
])('recognizes a full %s status', (_label, fields, kind) => {
  expect(findCheckinPreset(presetId)!.matchStatus({
    status: 200,
    body: { code: 0, data: { ...claimableStatus, ...fields } },
  })).toEqual({ kind });
});

it.each([
  ['SPA HTML', 200, '<!doctype html><html>Check-in</html>'],
  ['Cloudflare JSON', 403, { errors: [{ code: 1010, message: 'Access denied' }] }],
  ['generic 401', 401, { code: 'UNAUTHORIZED', message: 'Authorization header is required' }],
  ['correct JSON on failure HTTP', 403, { code: 0, data: claimableStatus }],
  ['sparse disabled', 200, { code: 0, data: { enabled: false } }],
  ['application error', 200, { code: 400, data: claimableStatus }],
  ['string success code', 200, { code: '0', data: claimableStatus }],
  ['array data', 200, { code: 0, data: [claimableStatus] }],
  ['Linxi look-alike', 200, { code: 0, data: {
    enabled: true, checked_in_today: false, turnstile_required: true, check_in_date: '2026-12-01',
  } }],
  ['PR #1531 look-alike', 200, { code: 0, data: {
    enabled: true, checked_in_today: false, current_streak: 3, check_in_date: '2026-12-01',
    reward_type: 'balance', reward_amount: 5, history_visible: true, total_checkins: 3,
  } }],
])('does not match %s', (_label, status, body) => {
  expect(findCheckinPreset(presetId)!.matchStatus({ status, body })).toBeNull();
});

it.each([
  ['current_streak', '3'],
  ['checked_in_today', 0],
  ['streak_bonus_percent', Infinity],
  ['makeup_enabled', 'false'],
  ['makeup_cards', null],
  ['makeup_balance_cost', '10'],
  ['makeup_max_days', 7.5],
  ['turnstile_required', 'true'],
  ['eligible', 0],
])('rejects an incorrectly typed %s value', (field, value) => {
  expect(findCheckinPreset(presetId)!.matchStatus({
    status: 200,
    body: { code: 0, data: { ...claimableStatus, [field]: value } },
  })).toBeNull();
});

// Modeled from the V01/V03 research contracts, not captured upstream responses.
const periodAndRedeemFixtures = [
  {
    id: 'sub2api-chatflows-period',
    rewardKind: 'balance',
    data: {
      period_key: '2026-12-01', can_checkin: true, checked_in: false, amount: 50,
      next_reset_at: '2026-12-02T12:00:00+08:00', timezone: 'Asia/Shanghai', reset_hour: 12,
    },
    claimed: { checked_in: true },
    malformed: [
      ['period_key', 20261201], ['period_key', ''], ['can_checkin', 'true'],
      ['checked_in', 0], ['amount', '50'], ['amount', -1], ['amount', Infinity],
      ['next_reset_at', 1796184000], ['next_reset_at', ''], ['next_reset_at', 'not-a-timestamp'],
      ['next_reset_at', '2026-12-02T00:00:00+08:00'], ['timezone', 'UTC'],
      ['reset_hour', '12'], ['reset_hour', 0],
    ] as Array<[string, unknown]>,
  },
  {
    id: 'sub2api-pro-redeem',
    rewardKind: 'balance',
    data: { enabled: true, checked_in_today: false, reward_min: 1, reward_max: 3 },
    claimed: { checked_in_today: true, reward_amount: 2 },
    malformed: [
      ['enabled', 1], ['checked_in_today', 'false'], ['reward_min', '1'],
      ['reward_min', -1], ['reward_max', Infinity], ['reward_max', 0.5],
      ['reward_amount', '2'], ['reward_amount', null], ['reward_amount', -1],
    ] as Array<[string, unknown]>,
  },
];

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

const forkFixtures = [domen, tokenstation, rulanup, gaotk, hvjava];

function success(data: unknown): CheckinReply {
  return { status: 200, body: { code: 0, data } };
}

const automaticFixtures = [...forkFixtures, ...periodAndRedeemFixtures];

describe.each(automaticFixtures)('$id automatic preset', ({ id, data, claimed, rewardKind }) => {
  it('advertises its reward kind with a Chinese label', () => {
    expect(listCheckinPresets()).toContainEqual({
      id, label: expect.stringMatching(/[\u4e00-\u9fff]/), platform: 'sub2api', automationMode: 'automatic', rewardKind,
    });
  });

  it('distinguishes claimable and completed replies without exposing upstream fields', () => {
    const preset = findCheckinPreset(id)!;
    expect(preset.matchStatus(success(data))).toEqual({ kind: 'claimable' });
    expect(preset.matchStatus(success({ ...data, user_id: 123, email: 'private@example.invalid' }))).toEqual({ kind: 'claimable' });
    expect(preset.matchStatus(success({ ...data, ...claimed }))).toEqual({ kind: 'claimed' });
  });
});

describe.each(periodAndRedeemFixtures)('$id modeled status contract', ({ id, data, claimed, malformed }) => {
  /** Match a modeled status with optional field overrides. */
  function match(fields: Record<string, unknown> = {}) {
    return findCheckinPreset(id)!.matchStatus({ status: 200, body: { code: 0, data: { ...data, ...fields } } });
  }

  it.each(['verification_required', 'captcha_required', 'turnstile_required'])('vetoes the explicit %s gate', (field) => {
    expect(match({ [field]: true })).toEqual({ kind: 'manual_verification_required' });
    expect(match({ [field]: false })).toEqual({ kind: 'claimable' });
    expect(match({ [field]: 'true' })).toBeNull();
  });

  it.each(['eligible', 'can_checkin', 'can_check_in'])('honors the %s eligibility veto', (field) => {
    expect(match({ [field]: false })).toEqual({ kind: 'not_eligible' });
    expect(match({ [field]: 0 })).toBeNull();
  });

  it.each(malformed)('rejects malformed %s (%s)', (field, value) => {
    expect(match({ [field]: value })).toBeNull();
  });

  it.each(Object.keys(data))('requires the %s field even for a completed status', (field) => {
    const incomplete: Record<string, unknown> = { ...data, ...claimed };
    delete incomplete[field];
    expect(findCheckinPreset(id)!.matchStatus({ status: 200, body: { code: 0, data: incomplete } })).toBeNull();
  });

  it.each([
    ['HTML', 200, '<html>Sign in</html>'],
    ['authorization failure', 401, { code: 0, data }],
    ['WAF failure', 403, { code: 0, data }],
    ['conflict status', 409, { code: 0, data }],
    ['redirect', 302, { code: 0, data }],
    ['application error', 200, { code: 1, data }],
    ['string code', 200, { code: '0', data }],
    ['missing code', 200, { data }],
    ['array data', 200, { code: 0, data: [data] }],
    ['sparse disabled', 200, { code: 0, data: { enabled: false } }],
    ['Qingxiang shape', 200, { code: 0, data: claimableStatus }],
  ])('rejects %s', (_label, status, body) => {
    expect(findCheckinPreset(id)!.matchStatus({ status, body })).toBeNull();
  });
});

it('accepts an opaque upstream Chatflows period identifier', () => {
  expect(findCheckinPreset('sub2api-chatflows-period')!.matchStatus({
    status: 201,
    body: { code: 0, data: { ...periodAndRedeemFixtures[0].data, period_key: 'upstream-period-17' } },
  })).toEqual({ kind: 'claimable' });
});

it('recognizes disabled Pro and validates its optional reward even when disabled', () => {
  expect(findCheckinPreset('sub2api-pro-redeem')!.matchStatus({
    status: 200, body: { code: 0, data: { ...periodAndRedeemFixtures[1].data, enabled: false } },
  })).toEqual({ kind: 'disabled' });
  expect(findCheckinPreset('sub2api-pro-redeem')!.matchStatus({
    status: 200, body: { code: 0, data: { ...periodAndRedeemFixtures[1].data, enabled: false, reward_amount: '2' } },
  })).toBeNull();
});

describe.each(forkFixtures)('$id', ({ id, data, disabled }) => {
  if (disabled) {
    it('recognizes a complete disabled reply', () => {
      expect(findCheckinPreset(id)!.matchStatus(success({ ...data, ...disabled }))).toEqual({ kind: 'disabled' });
    });
  }

  it('rejects missing or mistyped discriminators', () => {
    for (const field of Object.keys(data)) {
      const incomplete: Record<string, unknown> = { ...data };
      delete incomplete[field];
      expect(findCheckinPreset(id)!.matchStatus(success(incomplete)), `missing ${field}`).toBeNull();
      expect(findCheckinPreset(id)!.matchStatus(success({ ...data, [field]: {} })), `invalid ${field}`).toBeNull();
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
      expect(findCheckinPreset(id)!.matchStatus(reply)).toBeNull();
    }
  });

  it('requires manual verification or skips ineligibility when an explicit gate is present', () => {
    for (const field of ['turnstile_required', 'captcha_required', 'verification_required']) {
      expect(findCheckinPreset(id)!.matchStatus(success({ ...data, [field]: true }))).toEqual({ kind: 'manual_verification_required' });
      expect(findCheckinPreset(id)!.matchStatus(success({ ...data, [field]: 'true' }))).toBeNull();
    }
    expect(findCheckinPreset(id)!.matchStatus(success({ ...data, eligible: false }))).toEqual({ kind: 'not_eligible' });
  });
});

it.each([
  ['upcoming', '2026-12-03T00:00:00Z', '2026-12-10T00:00:00Z'],
  ['ended', '2026-11-15T00:00:00Z', '2026-11-22T00:00:00Z'],
])('does not offer a tokenstation claim for an %s activity', (state, start_at, end_at) => {
  expect(findCheckinPreset(tokenstation.id)!.matchStatus(success({
    ...tokenstation.data, state, active: false, start_at, end_at,
  }))).toEqual({ kind: 'not_eligible' });
});

it.each([
  { state: 'ended' }, { state: 'unknown' }, { active: false }, { start_at: null },
  { start_at: '2026-12-07T00:00:00Z' }, { next_reset_at: '2026-12-03T00:00:00+08:00' },
  { claimed_today: true }, { claim: { reward_amount: 1.5 } },
])('rejects contradictory tokenstation metadata: %j', (patch) => {
  expect(findCheckinPreset(tokenstation.id)!.matchStatus(success({ ...tokenstation.data, ...patch }))).toBeNull();
});

it('recognizes a configured hvjava reward range without deriving its database day', () => {
  expect(findCheckinPreset(hvjava.id)!.matchStatus(success({ ...hvjava.data, min_reward: 45, max_reward: 60 })))
    .toEqual({ kind: 'claimable' });
  expect(findCheckinPreset(hvjava.id)!.matchStatus(success({ ...hvjava.data, ...hvjava.claimed, min_reward: 45, max_reward: 60 })))
    .toEqual({ kind: 'claimed' });
});

it.each(forkFixtures)('matches the $id reply against only its own preset', ({ id, data }) => {
  expect(listCheckinPresets()
    .filter((preset) => findCheckinPreset(preset.id)!.matchStatus(success(data)))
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
  expect(listCheckinPresets().filter((preset) => findCheckinPreset(preset.id)!.matchStatus(success(data)))).toEqual([]);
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
    .filter((preset) => preset.automationMode === 'automatic' && findCheckinPreset(preset.id)!.matchStatus(success(data))))
    .toEqual([]);
});
