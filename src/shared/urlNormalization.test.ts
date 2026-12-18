import { describe, expect, it } from 'vitest';

import { stripTrailingSlashes } from './urlNormalization.js';

describe('stripTrailingSlashes', () => {
  it('removes trailing slashes without using regex behavior', () => {
    expect(stripTrailingSlashes('')).toBe('');
    expect(stripTrailingSlashes('https://api.example.com')).toBe('https://api.example.com');
    expect(stripTrailingSlashes('https://api.example.com///')).toBe('https://api.example.com');
    expect(stripTrailingSlashes('/api/v1///')).toBe('/api/v1');
    expect(stripTrailingSlashes('////')).toBe('');
  });

  it('handles large slash runs and preserves non-trailing URL data', () => {
    const slashes = '/'.repeat(100_000);
    expect(stripTrailingSlashes(`https://api.example.com${slashes}`)).toBe('https://api.example.com');
    expect(stripTrailingSlashes(`${slashes}x`)).toBe(`${slashes}x`);
    expect(stripTrailingSlashes(`https://api.example.com${slashes}?next=/a#fragment`))
      .toBe(`https://api.example.com${slashes}?next=/a#fragment`);
  });
});
