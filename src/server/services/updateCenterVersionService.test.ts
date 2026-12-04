import { beforeEach, describe, expect, it, vi } from 'vitest';
import { buildDesktopServerEnv } from '../../desktop/runtime.js';

const { fetchMock } = vi.hoisted(() => ({ fetchMock: vi.fn() }));

vi.mock('undici', async () => {
  const actual = await vi.importActual<typeof import('undici')>('undici');
  return { ...actual, fetch: (...args: unknown[]) => fetchMock(...args) };
});

import {
  buildServerReleaseAssetName,
  compareStableSemVer,
  fetchStableGitHubRelease,
  findChecksumsAsset,
  findServerReleaseAsset,
  normalizeUpdateCenterArchitecture,
  parseStableSemVer,
  selectLatestStableGitHubRelease,
  selectLatestGitHubRelease,
  fetchLatestGitHubRelease,
  fetchGitHubRelease,
  getCurrentRuntimeVersion,
} from './updateCenterVersionService.js';

describe('updateCenterVersionService', () => {
  beforeEach(() => fetchMock.mockReset());

  it('uses the desktop application version even when the packaged cwd has no package.json', () => {
    const cwd = vi.spyOn(process, 'cwd').mockReturnValue('/missing/Metapi.app/Contents/Resources');
    const env = buildDesktopServerEnv({
      inheritedEnv: { METAPI_RELEASE_VERSION: '0.0.0' },
      userDataDir: '/tmp/metapi-version-data', logsDir: '/tmp/metapi-version-logs',
      port: 4000, appVersion: '1.4.0',
    });
    vi.stubEnv('METAPI_RELEASE_VERSION', env.METAPI_RELEASE_VERSION);
    try {
      expect(getCurrentRuntimeVersion()).toBe('1.4.0');
    } finally {
      cwd.mockRestore();
      vi.unstubAllEnvs();
    }
  });

  it('normalizes and compares stable semantic versions numerically', () => {
    const first = parseStableSemVer('v1.2.3');
    const second = parseStableSemVer('1.10.0');
    expect(first?.normalized).toBe('1.2.3');
    expect(compareStableSemVer(first!, second!)).toBeLessThan(0);
    expect(parseStableSemVer('1.2.3-beta.1')).toBeNull();
    expect(parseStableSemVer('1.2.3+build.1')).toBeNull();
    expect(parseStableSemVer('01.2.3')).toBeNull();
  });

  it('accepts only the supported Linux architectures', () => {
    expect(normalizeUpdateCenterArchitecture('x64')).toBe('amd64');
    expect(normalizeUpdateCenterArchitecture('aarch64')).toBe('arm64');
    expect(normalizeUpdateCenterArchitecture('arm')).toBeNull();
  });

  it('selects the highest non-prerelease GitHub release and its assets', () => {
    const candidate = selectLatestStableGitHubRelease([
      { tag_name: 'v1.2.0', draft: false, prerelease: false, assets: [] },
      { tag_name: 'v1.3.0-rc.1', draft: false, prerelease: true, assets: [] },
      {
        tag_name: 'v1.10.0',
        html_url: 'https://github.com/cita-777/metapi/releases/tag/v1.10.0',
        draft: false,
        prerelease: false,
        assets: [
          { name: 'metapi-server-v1.10.0-linux-amd64.tar.gz', browser_download_url: 'https://github.com/a' },
          { name: 'checksums.txt', browser_download_url: 'https://github.com/c' },
        ],
      },
    ]);
    expect(candidate?.normalizedVersion).toBe('1.10.0');
    expect(findServerReleaseAsset(candidate!, 'amd64')?.name).toBe(buildServerReleaseAssetName('1.10.0', 'amd64'));
    expect(findChecksumsAsset(candidate!)?.name).toBe('checksums.txt');
  });

  it('fetches a pinned stable release from the official API', async () => {
    fetchMock.mockResolvedValue(new Response(JSON.stringify({
      tag_name: 'v1.4.0',
      draft: false,
      prerelease: false,
      assets: [],
    }), { status: 200 }));
    await expect(fetchStableGitHubRelease('1.4.0')).resolves.toMatchObject({ normalizedVersion: '1.4.0' });
    expect(String(fetchMock.mock.calls[0]?.[0] || '')).toContain('/repos/cita-777/metapi/releases/tags/v1.4.0');
  });

  it('filters prerelease metadata by channel and promotes a newer stable release in development', () => {
    const releases = [
      { tag_name: 'v1.4.0', draft: false, prerelease: false },
      { tag_name: 'v1.4.1-dev.2', draft: false, prerelease: true },
      { tag_name: 'v1.4.1-dev.10', draft: false, prerelease: true },
      { tag_name: 'v2.0.0-dev.1', draft: false, prerelease: false },
      { tag_name: 'v3.0.0', draft: false, prerelease: true },
      { tag_name: 'v4.0.0-dev.1', draft: true, prerelease: true },
    ];
    expect(selectLatestGitHubRelease(releases, 'stable')?.normalizedVersion).toBe('1.4.0');
    expect(selectLatestGitHubRelease(releases, 'development')?.normalizedVersion).toBe('1.4.1-dev.10');
    expect(selectLatestGitHubRelease([...releases, { tag_name: 'v1.4.1', draft: false, prerelease: false }], 'development')?.normalizedVersion).toBe('1.4.1');
    expect(buildServerReleaseAssetName('1.4.1-dev.10', 'arm64')).toBe('metapi-server-v1.4.1-dev.10-linux-arm64.tar.gz');
  });

  it('finds the stable release beyond a full page of development releases', async () => {
    fetchMock.mockResolvedValueOnce(new Response(JSON.stringify(Array.from({ length: 100 }, (_, i) => ({
      tag_name: `v1.5.0-dev.${i + 1}`, draft: false, prerelease: true,
    })))))
      .mockResolvedValueOnce(new Response(JSON.stringify([{ tag_name: 'v1.4.1', draft: false, prerelease: false }])));
    expect(await fetchLatestGitHubRelease('stable')).toMatchObject({ normalizedVersion: '1.4.1' });
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(fetchMock.mock.calls[1][0]).toContain('page=2');
  });

  it('pins full development tags and rejects a mismatched returned version', async () => {
    fetchMock.mockResolvedValue(new Response(JSON.stringify({ tag_name: 'v1.4.1-dev.2', draft: false, prerelease: true })));
    await expect(fetchGitHubRelease('1.4.1-dev.1', 'development')).resolves.toBeNull();
    expect(fetchMock.mock.calls[0][0]).toContain('/tags/v1.4.1-dev.1');
    fetchMock.mockClear();
    await expect(fetchGitHubRelease('1.4.1-dev.1', 'stable')).resolves.toBeNull();
    expect(fetchMock).not.toHaveBeenCalled();
  });
  it('defers discovery and pinned requests until the shared GitHub quota resets', async () => {
    const now = Date.now(); const reset = Math.ceil(now / 1000) + 3600;
    fetchMock.mockResolvedValueOnce(new Response('limited', { status: 403, headers: { 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': String(reset) } }));
    await expect(fetchLatestGitHubRelease()).rejects.toMatchObject({ retryAt: reset * 1000 });
    await expect(fetchGitHubRelease('1.4.0')).rejects.toMatchObject({ retryAt: reset * 1000 });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const clock = vi.spyOn(Date, 'now').mockReturnValue(reset * 1000 + 1);
    try {
      fetchMock.mockResolvedValueOnce(new Response(JSON.stringify([{ tag_name: 'v1.4.1' }])));
      await expect(fetchLatestGitHubRelease()).resolves.toMatchObject({ normalizedVersion: '1.4.1' });
      expect(fetchMock).toHaveBeenCalledTimes(2);
    } finally { clock.mockRestore(); }
  });

  it('never shortens a backoff when concurrent responses arrive out of order', async () => {
    const now = Date.now() + 24 * 3600_000;
    const clock = vi.spyOn(Date, 'now').mockReturnValue(now);
    let finishFirst!: (response: Response) => void; let finishSecond!: (response: Response) => void;
    fetchMock.mockImplementationOnce(() => new Promise((resolve) => { finishFirst = resolve; }))
      .mockImplementationOnce(() => new Promise((resolve) => { finishSecond = resolve; }));
    try {
      const first = expect(fetchLatestGitHubRelease()).rejects.toMatchObject({ retryAt: now + 3600_000 });
      const second = expect(fetchGitHubRelease('1.4.0')).rejects.toMatchObject({ retryAt: now + 3600_000 });
      finishFirst(new Response('limited', { status: 429, headers: { 'retry-after': '3600' } }));
      await first;
      finishSecond(new Response('limited', { status: 429, headers: { 'retry-after': '60' } }));
      await second;
      clock.mockReturnValue(now + 120_000);
      await expect(fetchLatestGitHubRelease()).rejects.toMatchObject({ retryAt: now + 3600_000 });
      expect(fetchMock).toHaveBeenCalledTimes(2);
    } finally { clock.mockRestore(); }
  });

});
