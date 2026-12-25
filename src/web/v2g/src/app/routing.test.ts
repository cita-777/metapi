import { describe, expect, it } from 'vitest';
import { NAVIGATION } from '@/components/shared/navigation';
import { legacyConnectionTarget, legacyRouteTarget } from './routing';

describe('legacy hash routes', () => {
  it('导航里的 17 个页面和已并入站点页的 /accounts 都保留路径和查询参数', () => {
    const paths = NAVIGATION.map((item) => item.path);
    expect(paths).toHaveLength(17);
    expect(paths).not.toContain('/accounts');
    for (const path of [...paths, '/accounts']) {
      const target = `${path}?create=1&edit=2&siteId=3&model=a%2Fb`;
      expect(legacyRouteTarget(`#${target}`)).toBe(target);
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

describe('/accounts 的旧链接', () => {
  it.each([
    ['', '/sites?'],
    ['edit=7', '/sites?connection=7'],
    ['focusAccountId=7', '/sites?connection=7'],
    ['edit=7&focusAccountId=8', '/sites?connection=7'],
    ['create=1', '/sites?connect=any'],
    ['create=1&siteId=3', '/sites?connect=3'],
    ['siteId=3', '/sites?siteId=3'],
    ['segment=apikey&q=demo', '/sites?q=demo'],
    ['segment=tokens', '/tokens?'],
    ['segment=tokens&create=1&accountId=7', '/tokens?create=1&accountId=7'],
    ['segment=tokens&focusAccountId=7', '/tokens?accountId=7'],
    ['segment=tokens&edit=5&focusTokenId=5&q=demo', '/tokens?edit=5&focusTokenId=5&q=demo'],
  ])('%s 转到 %s', (query, target) => {
    expect(legacyConnectionTarget(new URLSearchParams(query))).toBe(target);
  });
});
