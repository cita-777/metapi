import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

export const RELEASE_CHECKSUM_SIGNATURE_ASSET = 'checksums.txt.sigstore.json';
export const UPDATE_CENTER_COSIGN = '/usr/local/bin/cosign';
const GITHUB_OIDC_ISSUER = 'https://token.actions.githubusercontent.com';
const OFFICIAL_RELEASE_WORKFLOW = 'https://github.com/cita-777/metapi/.github/workflows/release.yml';

const execute = promisify(execFile);

export class ReleaseSignatureVerificationError extends Error {
  constructor(public readonly code: string, message: string, cause: unknown) { super(message, { cause }); }
}

export async function verifyOfficialReleaseChecksums(
  checksumPath: string,
  signaturePath: string,
  version: string,
  signal?: AbortSignal,
): Promise<void> {
  const deadline = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => { timedOut = true; deadline.abort(); }, 45_000);
  timer.unref?.();
  try {
    await execute(UPDATE_CENTER_COSIGN, [
    'verify-blob',
    '--bundle', signaturePath,
    '--certificate-identity', `${OFFICIAL_RELEASE_WORKFLOW}@refs/tags/v${version}`,
    '--certificate-oidc-issuer', GITHUB_OIDC_ISSUER,
    checksumPath,
  ], { signal: signal ? AbortSignal.any([signal, deadline.signal]) : deadline.signal, maxBuffer: 128 * 1024 });
  } catch (error) {
    const failure = error as NodeJS.ErrnoException & { killed?: boolean; signal?: string; stderr?: string };
    const stderr = failure.stderr || '';
    const invalid = typeof failure.code === 'number' && /(?:no matching signatures|invalid signature|signature verification failed|certificate identity|certificate.*issuer|failed to verify.*signature)/i.test(stderr);
    const code = signal?.aborted ? 'DOWNLOAD_ABORTED'
      : timedOut ? 'VERIFIER_TIMEOUT'
      : failure.code === 'ENOENT' || failure.code === 'EACCES' ? 'VERIFIER_UNAVAILABLE'
        : invalid ? 'SIGNATURE_INVALID' : 'VERIFIER_FAILED';
    throw new ReleaseSignatureVerificationError(code, code === 'SIGNATURE_INVALID'
      ? 'release checksum manifest failed signature verification'
      : `release signature verifier failed (${code})`, error);
  } finally { clearTimeout(timer); }
}
