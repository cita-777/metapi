import { describe, expect, it } from 'vitest';
import { highestStableTag, listReleases } from './highest-stable-tag.mjs';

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

  it('reads every page of releases and rejects failed responses', async () => {
    const urls: string[] = [];
    const pages = [Array(100).fill({ tag_name: 'v1.0.0' }), [{ tag_name: 'v1.1.0' }]];
    const fetchImpl = async (url: string, init: { headers: Record<string, string> }) => {
      urls.push(url);
      expect(init.headers.authorization).toBe('Bearer synthetic');
      return Response.json(pages[urls.length - 1]);
    };
    await expect(listReleases({ repository: 'owner/app', token: 'synthetic', fetchImpl })).resolves.toEqual(pages);
    expect(urls.map((url) => new URL(url).searchParams.get('page'))).toEqual(['1', '2']);
    await expect(listReleases({
      repository: 'owner/app', token: 'synthetic', fetchImpl: async () => new Response('', { status: 502 }),
    })).rejects.toThrow('HTTP 502');
  });
});
