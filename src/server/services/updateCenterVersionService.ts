import { fetch, type RequestInit as UndiciRequestInit } from 'undici';
import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { compareReleaseVersions, parseReleaseVersion, type ReleaseVersion, type ReleaseChannel } from '../shared/stableVersion.js';

export { compareStableSemVer, parseStableSemVer, parseReleaseVersion, compareReleaseVersions, type StableSemVer } from '../shared/stableVersion.js';

export type UpdateCenterVersionSource = 'github-release';

export type UpdateCenterReleaseAsset = {
  name: string;
  downloadUrl: string;
  size: number | null;
  contentType: string | null;
};

export type UpdateCenterVersionCandidate = {
  source: UpdateCenterVersionSource;
  channel?: ReleaseChannel;
  prerelease?: boolean;
  rawVersion: string;
  normalizedVersion: string;
  url: string | null;
  tagName: string;
  digest: null;
  displayVersion: string;
  publishedAt: string | null;
  assets: UpdateCenterReleaseAsset[];
};

export type GitHubReleaseAssetRecord = {
  name?: string | null;
  browser_download_url?: string | null;
  size?: number | null;
  content_type?: string | null;
};

export type GitHubReleaseRecord = {
  tag_name?: string | null;
  html_url?: string | null;
  draft?: boolean;
  prerelease?: boolean;
  published_at?: string | null;
  name?: string | null;
  assets?: GitHubReleaseAssetRecord[];
};

export const UPDATE_CENTER_RELEASE_REPOSITORY = 'cita-777/metapi';
export const UPDATE_CENTER_GITHUB_RELEASES_URL = `https://api.github.com/repos/${UPDATE_CENTER_RELEASE_REPOSITORY}/releases`;
export const UPDATE_CENTER_GITHUB_RELEASE_BY_TAG_URL = (tag: string) =>
  `https://api.github.com/repos/${UPDATE_CENTER_RELEASE_REPOSITORY}/releases/tags/${encodeURIComponent(tag)}`;
export const UPDATE_CENTER_RELEASE_FETCH_TIMEOUT_MS = 5_000;
export const UPDATE_CENTER_SERVER_ARCHIVE_PREFIX = 'metapi-server-v';

function normalizeString(value: unknown): string {
  return typeof value === 'string' ? value.trim() : '';
}

function normalizeReleaseAsset(input: GitHubReleaseAssetRecord): UpdateCenterReleaseAsset | null {
  const name = normalizeString(input.name);
  const downloadUrl = normalizeString(input.browser_download_url);
  if (!name || !downloadUrl) return null;
  return {
    name,
    downloadUrl,
    size: typeof input.size === 'number' && Number.isFinite(input.size) && input.size >= 0
      ? Math.trunc(input.size)
      : null,
    contentType: normalizeString(input.content_type) || null,
  };
}

function toCandidate(release: GitHubReleaseRecord, semver: ReleaseVersion): UpdateCenterVersionCandidate {
  return {
    source: 'github-release',
    channel: semver.channel,
    prerelease: semver.channel === 'development',
    rawVersion: normalizeString(release.tag_name) || semver.raw,
    normalizedVersion: semver.normalized,
    url: normalizeString(release.html_url) || null,
    tagName: normalizeString(release.tag_name) || `v${semver.normalized}`,
    digest: null,
    displayVersion: semver.normalized,
    publishedAt: normalizeString(release.published_at) || null,
    assets: Array.isArray(release.assets)
      ? release.assets
        .map((asset) => normalizeReleaseAsset(asset))
        .filter((asset): asset is UpdateCenterReleaseAsset => !!asset)
      : [],
  };
}

export function normalizeUpdateCenterArchitecture(value: string | null | undefined): 'amd64' | 'arm64' | null {
  const normalized = String(value || '').trim().toLowerCase();
  if (normalized === 'x64' || normalized === 'x86_64' || normalized === 'amd64') return 'amd64';
  if (normalized === 'arm64' || normalized === 'aarch64') return 'arm64';
  return null;
}

export function getCurrentUpdateCenterArchitecture(value: string = process.arch): 'amd64' | 'arm64' | null {
  return normalizeUpdateCenterArchitecture(value);
}

export function buildServerReleaseAssetName(version: string, architecture: 'amd64' | 'arm64'): string {
  const semver = parseReleaseVersion(version);
  if (!semver) throw new Error(`invalid release version: ${version}`);
  return `${UPDATE_CENTER_SERVER_ARCHIVE_PREFIX}${semver.normalized}-linux-${architecture}.tar.gz`;
}

export function selectLatestGitHubRelease(
  releases: GitHubReleaseRecord[],
  channel: ReleaseChannel = 'stable',
): UpdateCenterVersionCandidate | null {
  let selected: { semver: ReleaseVersion; release: GitHubReleaseRecord } | null = null;
  for (const release of releases) {
    if (release?.draft) continue;
    const semver = parseReleaseVersion(release?.tag_name);
    if (!semver || release.tag_name !== `v${semver.normalized}`
      || !!release.prerelease !== (semver.channel === 'development')
      || (channel === 'stable' && semver.channel !== 'stable')) continue;
    if (!selected || compareReleaseVersions(semver, selected.semver)! > 0) selected = { semver, release };
  }
  return selected ? toCandidate(selected.release, selected.semver) : null;
}

export function selectLatestStableGitHubRelease(releases: GitHubReleaseRecord[]) {
  return selectLatestGitHubRelease(releases, 'stable');
}

function normalizeFetchError(error: unknown, label: string): Error {
  if (error instanceof Error && error.name === 'AbortError') {
    return new Error(`${label} timeout (${Math.round(UPDATE_CENTER_RELEASE_FETCH_TIMEOUT_MS / 1000)}s)`);
  }
  if (error instanceof Error && error.message) return error;
  return new Error(`${label} failed`);
}

let githubRetryAt = 0;
export class UpdateCenterGitHubRateLimitError extends Error {
  constructor(public readonly retryAt: number) { super(`GitHub release requests deferred until ${new Date(retryAt).toISOString()}`); }
}

async function fetchJsonWithTimeout(url: string, init: UndiciRequestInit, label: string): Promise<unknown> {
  if (Date.now() < githubRetryAt) throw new UpdateCenterGitHubRateLimitError(githubRetryAt);
  const controller = new AbortController();
  const timeoutHandle = setTimeout(() => controller.abort(), UPDATE_CENTER_RELEASE_FETCH_TIMEOUT_MS);
  timeoutHandle.unref?.();

  try {
    const response = await fetch(url, {
      ...init,
      signal: controller.signal,
    });
    if (!response.ok) {
      const retryAfter = response.headers?.get('retry-after');
      const remaining = response.headers?.get('x-ratelimit-remaining');
      if (response.status === 429 || (response.status === 403 && (remaining === '0' || retryAfter))) {
        const retryMs = retryAfter && /^\d+(?:\.\d+)?$/.test(retryAfter) ? Date.now() + Number(retryAfter) * 1000 : Date.parse(retryAfter || '');
        const resetMs = Number(response.headers?.get('x-ratelimit-reset')) * 1000;
        githubRetryAt = Math.max(githubRetryAt, Date.now() + 60_000, Number.isFinite(retryMs) ? retryMs : 0, Number.isFinite(resetMs) ? resetMs : 0);
        await response.body?.cancel().catch(() => undefined);
        throw new UpdateCenterGitHubRateLimitError(githubRetryAt);
      }
      await response.body?.cancel().catch(() => undefined);
      throw new Error(`${label} failed with HTTP ${response.status}`);
    }
    return await response.json();
  } catch (error) {
    throw normalizeFetchError(error, label);
  } finally {
    clearTimeout(timeoutHandle);
  }
}

function githubHeaders() {
  return {
    accept: 'application/vnd.github+json',
    'user-agent': 'metapi-update-center/2.0',
  };
}

export async function fetchLatestGitHubRelease(channel: ReleaseChannel = 'stable'): Promise<UpdateCenterVersionCandidate | null> {
  const releases: GitHubReleaseRecord[] = [];
  // GitHub lists publication order, which is not version order. Inspect every
  // page so frequent development releases cannot hide the latest stable tag.
  for (let page = 1; page <= 100; page += 1) {
    const payload = await fetchJsonWithTimeout(
      `${UPDATE_CENTER_GITHUB_RELEASES_URL}?per_page=100&page=${page}`,
      { headers: githubHeaders() }, 'GitHub releases lookup',
    );
    if (!Array.isArray(payload)) throw new Error('GitHub releases returned an invalid list');
    releases.push(...payload as GitHubReleaseRecord[]);
    if (payload.length < 100) return selectLatestGitHubRelease(releases, channel);
  }
  throw new Error('GitHub releases exceeded the discovery page limit');
}

export function fetchLatestStableGitHubRelease() { return fetchLatestGitHubRelease('stable'); }

export async function fetchGitHubRelease(version: string, channel: ReleaseChannel = 'development'): Promise<UpdateCenterVersionCandidate | null> {
  const semver = parseReleaseVersion(version);
  if (!semver || (channel === 'stable' && semver.channel !== 'stable')) return null;
  const payload = await fetchJsonWithTimeout(
    UPDATE_CENTER_GITHUB_RELEASE_BY_TAG_URL(`v${semver.normalized}`),
    { headers: githubHeaders() }, `GitHub release ${semver.normalized} lookup`,
  ) as GitHubReleaseRecord;
  const candidate = selectLatestGitHubRelease([payload], channel);
  return candidate?.normalizedVersion === semver.normalized ? candidate : null;
}

export function fetchStableGitHubRelease(version: string) { return fetchGitHubRelease(version, 'stable'); }

export function findServerReleaseAsset(
  candidate: UpdateCenterVersionCandidate,
  architecture = getCurrentUpdateCenterArchitecture(),
): UpdateCenterReleaseAsset | null {
  if (!architecture) return null;
  const expected = buildServerReleaseAssetName(candidate.normalizedVersion, architecture);
  return candidate.assets.find((asset) => asset.name === expected) || null;
}

export function findChecksumsAsset(candidate: UpdateCenterVersionCandidate): UpdateCenterReleaseAsset | null {
  return candidate.assets.find((asset) => asset.name === 'checksums.txt') || null;
}

export function getCurrentRuntimeVersion(): string {
  const explicit = normalizeString(process.env.METAPI_RELEASE_VERSION);
  if (explicit) return parseReleaseVersion(explicit)?.normalized || explicit;

  const releaseRoot = normalizeString(process.env.METAPI_RELEASE_ROOT);
  const manifestCandidates = [
    releaseRoot ? join(releaseRoot, 'release.json') : '',
    resolve(process.cwd(), 'release.json'),
  ].filter(Boolean);
  for (const manifestPath of manifestCandidates) {
    if (!existsSync(manifestPath)) continue;
    try {
      const payload = JSON.parse(readFileSync(manifestPath, 'utf8')) as { version?: unknown };
      const version = normalizeString(payload.version);
      if (version) return parseReleaseVersion(version)?.normalized || version;
    } catch {}
  }

  try {
    const packageJsonPath = resolve(process.cwd(), 'package.json');
    const payload = JSON.parse(readFileSync(packageJsonPath, 'utf8')) as { version?: unknown };
    const version = normalizeString(payload.version);
    return version || '0.0.0';
  } catch {
    return '0.0.0';
  }
}
