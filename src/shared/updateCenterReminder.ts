import { compareReleaseVersions } from '../../scripts/runtime/update-contract.mjs';
import { asTrimmedString } from './values.js';

export type UpdateReminderCandidate = {
  source: 'github-release';
  kind: 'new-version';
  candidateKey: string;
  displayVersion: string;
  tagName: string;
  digest: null;
};

export function resolveUpdateReminderCandidate({ currentVersion, latestRelease }: {
  currentVersion: string;
  latestRelease: { normalizedVersion: string; displayVersion: string; tagName: string } | null;
}): UpdateReminderCandidate | null {
  if (!latestRelease) return null;
  const version = asTrimmedString(latestRelease.normalizedVersion);
  const tagName = asTrimmedString(latestRelease.tagName || version);
  if (!tagName || compareReleaseVersions(currentVersion, version) !== -1) return null;

  return {
    source: 'github-release',
    kind: 'new-version',
    candidateKey: `github-release:${tagName}`,
    displayVersion: asTrimmedString(latestRelease.displayVersion || version),
    tagName,
    digest: null,
  };
}
