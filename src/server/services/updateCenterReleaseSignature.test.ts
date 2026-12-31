import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const { execute } = vi.hoisted(() => ({ execute: vi.fn() }));
vi.mock('node:child_process', () => ({ execFile: execute }));

import { verifyOfficialReleaseChecksums } from './updateCenterReleaseSignature.js';

describe('official release checksum identity', () => {
  beforeEach(() => {
    execute.mockReset().mockImplementation((_file, _args, _options, callback) => callback(null, '', ''));
  });

  afterEach(() => vi.useRealTimers());

  it.each(['1.4.0', '1.4.1-dev.12'])('pins the signer to the exact %s tag and official workflow', async (version) => {
    await verifyOfficialReleaseChecksums('/tmp/checksums.txt', '/tmp/checksums.sigstore.json', version);
    expect(execute).toHaveBeenCalledWith('/usr/local/bin/cosign', [
      'verify-blob', '--bundle', '/tmp/checksums.sigstore.json',
      '--certificate-identity', `https://github.com/cita-777/metapi/.github/workflows/release.yml@refs/tags/v${version}`,
      '--certificate-oidc-issuer', 'https://token.actions.githubusercontent.com', '/tmp/checksums.txt',
    ], expect.objectContaining({ signal: expect.any(AbortSignal) }), expect.any(Function));
  });


  it('classifies its own deadline separately from an external abort', async () => {
    vi.useFakeTimers();
    execute.mockImplementation((_file, _args, options, callback) => options.signal.addEventListener('abort', () => callback(Object.assign(new Error('aborted'), { name: 'AbortError' }))));
    const deadline = expect(verifyOfficialReleaseChecksums('/tmp/checksums.txt', '/tmp/signature.json', '1.4.0')).rejects.toMatchObject({ code: 'VERIFIER_TIMEOUT' });
    await vi.advanceTimersByTimeAsync(45_000);
    await deadline;
    const abort = new AbortController();
    const cancelled = expect(verifyOfficialReleaseChecksums('/tmp/checksums.txt', '/tmp/signature.json', '1.4.0', abort.signal)).rejects.toMatchObject({ code: 'DOWNLOAD_ABORTED' });
    abort.abort();
    await cancelled;
  });

  it.each([
    [{ code: 1, stderr: 'certificate identity does not match' }, 'SIGNATURE_INVALID'],
    [{ code: 'ENOENT' }, 'VERIFIER_UNAVAILABLE'],
    [{ code: 'EACCES' }, 'VERIFIER_UNAVAILABLE'],
    [{ killed: true, signal: 'SIGTERM' }, 'VERIFIER_FAILED'],
    [{ code: 1, stderr: 'network unavailable' }, 'VERIFIER_FAILED'],
    [{ name: 'AbortError' }, 'VERIFIER_FAILED'],
  ])('classifies verifier failure %j as %s', async (details, code) => {
    execute.mockImplementation((_file, _args, _options, callback) => callback(Object.assign(new Error('verification failed'), details), '', 'stderr' in details ? details.stderr : ''));
    await expect(verifyOfficialReleaseChecksums('/tmp/checksums.txt', '/tmp/signature.json', '1.4.0')).rejects.toMatchObject({ code });
  });
});
