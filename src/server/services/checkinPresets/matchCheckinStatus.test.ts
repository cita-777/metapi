import { describe, expect, it } from 'vitest';
import { listCheckinPresets, matchCheckinStatus } from './index.js';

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
  expect(matchCheckinStatus(presetId, {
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
  expect(matchCheckinStatus(presetId, {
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
  expect(matchCheckinStatus(presetId, { status, body })).toBeNull();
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
  expect(matchCheckinStatus(presetId, {
    status: 200,
    body: { code: 0, data: { ...claimableStatus, [field]: value } },
  })).toBeNull();
});

// Modeled from the V01/V03 research contracts, not captured upstream responses.
const automaticFixtures = [
  {
    id: 'sub2api-chatflows-period',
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
    data: { enabled: true, checked_in_today: false, reward_min: 1, reward_max: 3 },
    claimed: { checked_in_today: true, reward_amount: 2 },
    malformed: [
      ['enabled', 1], ['checked_in_today', 'false'], ['reward_min', '1'],
      ['reward_min', -1], ['reward_max', Infinity], ['reward_max', 0.5],
      ['reward_amount', '2'], ['reward_amount', null], ['reward_amount', -1],
    ] as Array<[string, unknown]>,
  },
];

describe.each(automaticFixtures)('$id modeled status contract', ({ id, data, claimed, malformed }) => {
  /** Match a modeled status with optional field overrides. */
  function match(fields: Record<string, unknown> = {}) {
    return matchCheckinStatus(id, { status: 200, body: { code: 0, data: { ...data, ...fields } } });
  }

  it('appears as an automatic balance preset with a Chinese label', () => {
    expect(listCheckinPresets()).toContainEqual({
      id, platform: 'sub2api', automationMode: 'automatic', rewardKind: 'balance',
      label: expect.stringMatching(/[\u4e00-\u9fff]/),
    });
  });

  it('recognizes a complete status without returning upstream data', () => {
    expect(match({ user_id: 123, email: 'private@example.invalid' })).toEqual({ kind: 'claimable' });
    expect(match(claimed)).toEqual({ kind: 'claimed' });
  });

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
    expect(matchCheckinStatus(id, { status: 200, body: { code: 0, data: incomplete } })).toBeNull();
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
    expect(matchCheckinStatus(id, { status, body })).toBeNull();
  });
});

it('accepts an opaque upstream Chatflows period identifier', () => {
  expect(matchCheckinStatus('sub2api-chatflows-period', {
    status: 201,
    body: { code: 0, data: { ...automaticFixtures[0].data, period_key: 'upstream-period-17' } },
  })).toEqual({ kind: 'claimable' });
});

it('recognizes disabled Pro and validates its optional reward even when disabled', () => {
  expect(matchCheckinStatus('sub2api-pro-redeem', {
    status: 200, body: { code: 0, data: { ...automaticFixtures[1].data, enabled: false } },
  })).toEqual({ kind: 'disabled' });
  expect(matchCheckinStatus('sub2api-pro-redeem', {
    status: 200, body: { code: 0, data: { ...automaticFixtures[1].data, enabled: false, reward_amount: '2' } },
  })).toBeNull();
});

