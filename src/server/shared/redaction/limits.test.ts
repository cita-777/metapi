import { describe, expect, it } from 'vitest';
import { checkActions, checkAllow, MAX_ALLOW, MAX_ALLOW_LEN } from './index.js';

describe('settings limits', () => {
  it('trims and de-duplicates the allow list, and bounds it', () => {
    expect(checkAllow([' sk-abc ', 'SK-ABC', '', 'other'])).toEqual(['sk-abc', 'other']);
    expect(() => checkAllow(['x'.repeat(MAX_ALLOW_LEN + 1)])).toThrow(/at most 256/);
    expect(() => checkAllow(Array.from({ length: MAX_ALLOW + 1 }, (_, i) => `v${i}`))).toThrow(/at most 200/);
  });

  it('accepts warn and block for a kind name and rejects anything else', () => {
    expect(checkActions({ EMAIL: 'Warn', API_KEY: 'block', SECRET: 'mask', PHONE: '' })).toEqual({ EMAIL: 'warn', API_KEY: 'block' });
    expect(() => checkActions({ EMAIL: 'drop' })).toThrow(/mask, warn or block/);
    expect(() => checkActions({ email: 'warn' })).toThrow(/isn't a kind/);
    expect(checkActions({ CUSTOM_TICKET: 'block' })).toEqual({ CUSTOM_TICKET: 'block' });
  });
});
