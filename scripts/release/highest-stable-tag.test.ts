import { describe, expect, it } from 'vitest';
import { highestStableTag } from './highest-stable-tag.mjs';

describe('stable release image promotion', () => {
  it('keeps the largest published stable version across maintenance lines', () => {
    const stable = (tag_name: string) => ({ tag_name, draft: false, prerelease: false });
    expect(highestStableTag([
      [stable('v1.3.9'), { ...stable('v2.0.0'), draft: true }],
      [stable('v1.4.2'), stable('v1.4.10'), { ...stable('v2.0.0-beta.1'), prerelease: true }],
    ])).toBe('v1.4.10');
  });

  it('ignores noncanonical and prerelease tags even when marked stable', () => {
    expect(highestStableTag([[{ draft: false, prerelease: false, tag_name: 'v1.2.3-beta.1' }]])).toBe('');
  });
});
