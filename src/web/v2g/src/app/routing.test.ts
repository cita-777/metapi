import { describe, expect, it } from 'vitest';
import { NAVIGATION } from '@/components/shared/navigation';
import { legacyRouteTarget } from './routing';

describe('legacy hash routes', () => {
  it('preserves all 18 published paths and their query intents', () => {
    expect(NAVIGATION).toHaveLength(18);
    for (const item of NAVIGATION) {
      const query = '?create=1&edit=2&siteId=3&model=a%2Fb';
      expect(legacyRouteTarget(`#${item.path}${query}`)).toBe(
        `${item.path}${query}`,
      );
    }
  });
  it.each([
    '#access_token=private',
    '#/oauth/callback?code=secret',
    '#//evil.example/routes',
    '#/routes/../../api',
    '#/unknown',
    '#\\evil.example',
  ])('leaves non-app fragment %s unchanged', (hash) => {
    expect(legacyRouteTarget(hash)).toBeNull();
  });
});
