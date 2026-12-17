import { describe, expect, it } from 'vitest';
import { resolveReleaseTarget, validateRelease } from './validate-release.mjs';

describe('release target resolution', () => {
  it('normalizes stable and development targets with the tag contract', () => {
    expect(resolveReleaseTarget('1.5.0')).toEqual({ version: '1.5.0', tag: 'v1.5.0', channel: 'stable', prerelease: false });
    expect(resolveReleaseTarget('v2.0.0-dev.3')).toEqual({
      version: '2.0.0-dev.3', tag: 'v2.0.0-dev.3', channel: 'development', prerelease: true,
    });
    expect(validateRelease(resolveReleaseTarget('v1.5.0').tag, '1.5.0').version).toBe('1.5.0');
  });

  it.each(['', '1.5', '1.5.0-beta.1', '01.5.0', '1.5.0-dev.0', 'latest'])('rejects malformed version %j', (input) => {
    expect(() => resolveReleaseTarget(input)).toThrow('版本号无效');
  });

  it('rejects versions without an admin web entry', () => {
    expect(() => resolveReleaseTarget('3.0.0')).toThrow('supported release majors');
    expect(() => resolveReleaseTarget(undefined)).toThrow('版本号无效');
  });
});
