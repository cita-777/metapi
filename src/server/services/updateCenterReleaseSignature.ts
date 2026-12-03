import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

export const RELEASE_CHECKSUM_SIGNATURE_ASSET = 'checksums.txt.sigstore.json';
export const UPDATE_CENTER_COSIGN = '/usr/local/bin/cosign';
const GITHUB_OIDC_ISSUER = 'https://token.actions.githubusercontent.com';
const OFFICIAL_RELEASE_WORKFLOW = 'https://github.com/cita-777/metapi/.github/workflows/release.yml';

const execute = promisify(execFile);

export async function verifyOfficialReleaseChecksums(
  checksumPath: string,
  signaturePath: string,
  version: string,
  signal?: AbortSignal,
): Promise<void> {
  await execute(UPDATE_CENTER_COSIGN, [
    'verify-blob',
    '--bundle', signaturePath,
    '--certificate-identity', `${OFFICIAL_RELEASE_WORKFLOW}@refs/tags/v${version}`,
    '--certificate-oidc-issuer', GITHUB_OIDC_ISSUER,
    checksumPath,
  ], { signal, timeout: 45_000, maxBuffer: 128 * 1024 });
}
