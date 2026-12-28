import { describe, expect, it } from 'vitest';
import { resolveReleaseTarget, validateRelease } from './validate-release.mjs';

describe('release target resolution', () => {
  it('normalizes stable and development targets with the tag contract', () => {
    expect(resolveReleaseTarget('2.5.0')).toEqual({ version: '2.5.0', tag: 'v2.5.0', channel: 'stable', prerelease: false });
    expect(resolveReleaseTarget('v2.0.0-dev.3')).toEqual({
      version: '2.0.0-dev.3', tag: 'v2.0.0-dev.3', channel: 'development', prerelease: true,
    });
    expect(validateRelease(resolveReleaseTarget('v2.5.0').tag, '2.5.0').version).toBe('2.5.0');
  });

  it.each(['', '1.5', '2.5.0-beta.1', '02.5.0', '2.5.0-dev.0', 'latest'])('rejects malformed version %j', (input) => {
    expect(() => resolveReleaseTarget(input)).toThrow('版本号无效');
  });

  it.each(['1.4.0', '1.4.1-dev.1', '3.0.0'])('rejects unsupported release %s', (version) => {
    expect(() => resolveReleaseTarget(version)).toThrow('supported release majors: 2');
  });

  it('rejects a missing version', () => {
    expect(() => resolveReleaseTarget(undefined)).toThrow('版本号无效');
  });
});
