import { describe, expect, it } from 'vitest';
import { isRouteExactModel } from './utils.js';

describe('isRouteExactModel', () => {
  it('treats bracket-prefixed literal model names as exact patterns', () => {
    expect(isRouteExactModel({ modelPattern: '[NV]deepseek-v3.1-terminus' })).toBe(true);
  });
});
