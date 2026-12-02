import { expect, it } from 'vitest';
import { matchCheckinStatus } from './index.js';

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
  })).toEqual({ kind: 'claimable' });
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

