import { describe, expect, it } from 'vitest';
import { canRunDatabaseContract, compareReleaseVersions, isUpdateTaskId, normalizeDatabaseCompatibility, parseReleaseVersion } from './update-contract.mjs';

describe('shared release contract', () => {
  it('requires task identities to be individual directory names', () => {
    for (const value of ['.', '..', '../escape', 'a/b', '', 'a'.repeat(97)]) expect(isUpdateTaskId(value)).toBe(false);
    expect(isUpdateTaskId('update-1.4.0-dev.2')).toBe(true);
  });

  it('normalizes and compares stable semantic versions numerically', () => {
    const first = parseReleaseVersion('v1.2.3');
    const second = parseReleaseVersion('1.10.0');
    expect(first).toMatchObject({ normalized: '1.2.3', channel: 'stable' });
    expect(compareReleaseVersions(first, second)).toBeLessThan(0);
    expect(parseReleaseVersion('1.2.3-beta.1')).toBeNull();
    expect(parseReleaseVersion('1.2.3+build.1')).toBeNull();
    expect(parseReleaseVersion('01.2.3')).toBeNull();
  });

  it('retains the full development identity and compares numeric prerelease counters', () => {
    expect(parseReleaseVersion('v1.4.1-dev.12')).toMatchObject({ normalized: '1.4.1-dev.12', channel: 'development', development: 12 });
    const ordered = ['1.4.0', '1.4.1-dev.1', '1.4.1-dev.2', '1.4.1-dev.10', '1.4.1', '1.5.0-dev.1'];
    for (let i = 1; i < ordered.length; i++) expect(compareReleaseVersions(ordered[i - 1], ordered[i])).toBe(-1);
    expect(compareReleaseVersions('v1.4.1-dev.2', '1.4.1-dev.2')).toBe(0);
  });

  it.each(['1.4.0-dev', '1.4.0-dev.0', '1.4.0-dev.01', '01.4.0', '1.4.0-rc.1', '1.4.0+sha', '../1.4.0', '1.4.0-dev.9007199254740992'])('rejects unsupported identity %s', (input) => {
    expect(parseReleaseVersion(input)).toBeNull();
  });

  it('allows identical contracts in either direction and only append-only migrations forward', () => {
    const current = { schemaFingerprint: 'a'.repeat(64), migrations: [{ id: '0000_base', hash: 'b'.repeat(64) }] };
    const next = { schemaFingerprint: 'c'.repeat(64), migrations: [...current.migrations, { id: '0001_add', hash: 'd'.repeat(64) }] };
    expect(canRunDatabaseContract(current, current)).toBe(true);
    expect(canRunDatabaseContract(next, current)).toBe(false);
    expect(canRunDatabaseContract(next, current, true)).toBe(true);
    expect(canRunDatabaseContract(current, next, true)).toBe(false);
    expect(canRunDatabaseContract({ ...current, schemaFingerprint: 'e'.repeat(64) }, current, true)).toBe(false);
    expect(canRunDatabaseContract({ ...current, migrations: [{ id: '0000_base', hash: 'f'.repeat(64) }] }, current, true)).toBe(false);
    expect(canRunDatabaseContract(null, current)).toBe(false);
    expect(canRunDatabaseContract(current, null)).toBe(true);
    expect(normalizeDatabaseCompatibility({ ...current, migrations: [...current.migrations, ...current.migrations] })).toBeNull();
  });
});
