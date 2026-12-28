import { asTrimmedString } from './values.js';
import { compareReleaseVersions, parseReleaseVersion } from './stableVersion.js';

export type UpdateVersionCandidateLike = {
  normalizedVersion?: string | null;
  displayVersion?: string | null;
  tagName?: string | null;
};

export type UpdateReminderCandidate = {
  source: 'github-release';
  kind: 'new-version';
  candidateKey: string;
  displayVersion: string;
  tagName: string;
  digest: null;
};

export function normalizeStableVersion(value?: string | null): string {
  return parseReleaseVersion(asTrimmedString(value))?.normalized || '';
}

export function compareStableVersions(left?: string | null, right?: string | null): number | null {
  const leftSemVer = parseReleaseVersion(asTrimmedString(left));
  const rightSemVer = parseReleaseVersion(asTrimmedString(right));
  if (!leftSemVer || !rightSemVer) return null;
  return compareReleaseVersions(leftSemVer, rightSemVer);
}

export function buildUpdateReminderCandidateKey(
  _source: 'github-release' = 'github-release',
  candidate: { tagName?: string | null },
): string {
  const tagName = asTrimmedString(candidate.tagName);
  return tagName ? `github-release:${tagName}` : '';
}

export function resolveUpdateReminderCandidate(input: {
  currentVersion?: string | null;
  latestRelease?: UpdateVersionCandidateLike | null;
  githubRelease?: UpdateVersionCandidateLike | null;
}): UpdateReminderCandidate | null {
  const release = input.latestRelease || input.githubRelease;
  const version = asTrimmedString(release?.normalizedVersion);
  const tagName = asTrimmedString(release?.tagName || version);
  if (!version || !tagName) return null;

  const comparison = compareStableVersions(input.currentVersion, version);
  if (comparison !== -1) return null;

  return {
    source: 'github-release',
    kind: 'new-version',
    candidateKey: buildUpdateReminderCandidateKey('github-release', { tagName }),
    displayVersion: asTrimmedString(release?.displayVersion || version),
    tagName,
    digest: null,
  };
}
