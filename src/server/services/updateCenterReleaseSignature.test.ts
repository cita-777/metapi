import { beforeEach, describe, expect, it, vi } from 'vitest';

const { execute } = vi.hoisted(() => ({ execute: vi.fn() }));
vi.mock('node:child_process', () => ({ execFile: execute }));

import { verifyOfficialReleaseChecksums } from './updateCenterReleaseSignature.js';

describe('official release checksum identity', () => {
  beforeEach(() => {
    execute.mockReset().mockImplementation((_file, _args, _options, callback) => callback(null, '', ''));
  });

  it.each(['1.4.0', '1.4.1-dev.12'])('pins the signer to the exact %s tag and official workflow', async (version) => {
    await verifyOfficialReleaseChecksums('/tmp/checksums.txt', '/tmp/checksums.sigstore.json', version);
    expect(execute).toHaveBeenCalledWith('/usr/local/bin/cosign', [
      'verify-blob', '--bundle', '/tmp/checksums.sigstore.json',
      '--certificate-identity', `https://github.com/cita-777/metapi/.github/workflows/release.yml@refs/tags/v${version}`,
      '--certificate-oidc-issuer', 'https://token.actions.githubusercontent.com', '/tmp/checksums.txt',
    ], expect.objectContaining({ timeout: 45_000 }), expect.any(Function));
  });


  it.each([
    [{ code: 1, stderr: 'certificate identity does not match' }, 'SIGNATURE_INVALID'],
    [{ code: 'ENOENT' }, 'VERIFIER_UNAVAILABLE'],
    [{ code: 'EACCES' }, 'VERIFIER_UNAVAILABLE'],
    [{ killed: true, signal: 'SIGTERM' }, 'VERIFIER_TIMEOUT'],
    [{ code: 1, stderr: 'network unavailable' }, 'VERIFIER_FAILED'],
    [{ name: 'AbortError' }, 'DOWNLOAD_ABORTED'],
  ])('classifies verifier failure %j as %s', async (details, code) => {
    execute.mockImplementation((_file, _args, _options, callback) => callback(Object.assign(new Error('verification failed'), details), '', details.stderr || ''));
    await expect(verifyOfficialReleaseChecksums('/tmp/checksums.txt', '/tmp/signature.json', '1.4.0')).rejects.toMatchObject({ code });
  });
});
