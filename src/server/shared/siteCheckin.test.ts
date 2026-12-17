import { describe, expect, it } from 'vitest';
import {
  createCheckinPreset, CHECKIN_PRESETS, parseSiteCheckinConfig, resolveCheckinUrl,
  matchesCheckinRule, buildCheckinConfig, inferCheckinPreset,
} from './siteCheckin.js';

describe('site check-in configuration', () => {
  it('keeps native behavior for old sites and validates all six editable presets', () => {
    expect(parseSiteCheckinConfig(null)).toBeNull();
    expect(CHECKIN_PRESETS).toHaveLength(6);
    for (const preset of CHECKIN_PRESETS) {
      const config = createCheckinPreset(preset.id);
      expect(parseSiteCheckinConfig(JSON.stringify(config))).toEqual(config);
    }
  });
  it.each(['//evil.example/claim', 'https://evil.example/claim', '/\\evil.example/claim', '/claim\n'])('rejects unsafe paths %s', (path) => {
    const config = createCheckinPreset('panel');
    config.claimRequest.path = path;
    expect(() => parseSiteCheckinConfig(config)).toThrow();
  });
  it('rejects scripts, secrets in query templates, unknown fields and credential headers', () => {
    const config = createCheckinPreset('panel');
    expect(() => parseSiteCheckinConfig({ ...config, script: 'return true' })).toThrow();
    config.claimRequest.headers = { Authorization: 'shared-secret' };
    expect(() => parseSiteCheckinConfig(config)).toThrow();
    config.claimRequest.headers = {};
    config.claimRequest.path = '/claim?token={{accessToken}}';
    expect(() => parseSiteCheckinConfig(config)).toThrow();
  });
  it('keeps explicit root paths and renders month in the configured timezone', () => {
    expect(resolveCheckinUrl('https://panel.example/prefix', '/claim/api/daily', 'Asia/Shanghai')).toBe('https://panel.example/claim/api/daily');
    expect(resolveCheckinUrl('https://panel.example', '/calendar?month={{month}}', 'Asia/Shanghai', new Date('2026-12-31T17:00:00Z'))).toBe('https://panel.example/calendar?month=2027-01');
  });
  it('does not traverse prototypes or coerce booleans when evaluating rules', () => {
    expect(matchesCheckinRule({ checked_in: 'true' }, { path: 'checked_in', op: 'eq', value: true })).toBe(false);
    expect(matchesCheckinRule({}, { path: '__proto__.polluted', op: 'exists' })).toBe(false);
    expect(matchesCheckinRule({ available: 0.02 }, { path: 'available', op: 'gte', value: 0.01 })).toBe(true);
    expect(matchesCheckinRule({}, { path: 'available', op: 'gte', value: 0.01 })).toBe(false);
  });
  it('keeps legacy rows with a per-site schedule parseable while ignoring it', () => {
    const legacy = {
      ...createCheckinPreset('claim'),
      schedule: { mode: 'daily', at: '23:59', timeZone: 'Asia/Shanghai' },
    };
    const parsed = parseSiteCheckinConfig(JSON.stringify(legacy));
    expect(parsed?.mode).toBe('custom');
    expect(parsed && 'schedule' in parsed).toBe(false);
    expect(parsed && parsed.timeZone).toBe('Asia/Shanghai');
  });
  it('infers the protocol from a status response so users only supply two endpoints', () => {
    expect(inferCheckinPreset({ code: 0, data: { claimed_today: false } })).toBe('panel');
    expect(inferCheckinPreset({ code: 0, data: { checked_in: false } })).toBe('redeem');
    expect(inferCheckinPreset({ code: 0, data: { checked_in_today: false } })).toBe('signin');
    expect(inferCheckinPreset({ code: 0, data: { can_checkin: true } })).toBe('custom');
    expect(inferCheckinPreset({ claimed_today: false, available: 0.5 })).toBe('claim');
    expect(inferCheckinPreset({ checkin: { done: true }, user: { banned: false } })).toBe('perks');
    expect(inferCheckinPreset({ unexpected: true })).toBeNull();
    const config = buildCheckinConfig('claim', '/claim/api/status', '/claim/api/daily');
    expect(config.claimRequest.path).toBe('/claim/api/daily');
    expect(parseSiteCheckinConfig(config)).toEqual(config);
  });
});
