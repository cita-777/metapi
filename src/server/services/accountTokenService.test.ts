import '../test-fixtures/isolatedDb.js';
import { describe, expect, it } from 'vitest';
import { maskToken, normalizeTokenForDisplay } from './accountTokenService.js';

describe('maskToken', () => {
  it('keeps sk- prefix for short tokens', () => {
    const masked = maskToken('sk-abcde');
    expect(masked.startsWith('sk-')).toBe(true);
    expect(masked.includes('***')).toBe(true);
  });

  it('keeps sk- prefix for long tokens', () => {
    const masked = maskToken('sk-proj-abcdefghijklmnopqrstuvwxyz123456');
    expect(masked.startsWith('sk-')).toBe(true);
    expect(masked.includes('***')).toBe(true);
  });

  it('adds sk- when the upstream key has no prefix', () => {
    const masked = maskToken('example-key');
    expect(masked.startsWith('sk-')).toBe(true);
  });
});

describe('normalizeTokenForDisplay', () => {
  it('normalizes a missing prefix without duplicating an existing one', () => {
    expect(normalizeTokenForDisplay(' abc123 ')).toBe('sk-abc123');
    expect(normalizeTokenForDisplay('sk-abc123')).toBe('sk-abc123');
  });
});
