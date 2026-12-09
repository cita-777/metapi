import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { readDatabaseCompatibility, releaseMetadata } from './release-metadata.mjs';
import { validateRelease, validateVersionedTag } from './validate-release.mjs';

const roots: string[] = [];
afterEach(() => roots.splice(0).forEach((root) => rmSync(root, { recursive: true, force: true })));

function fixture() {
  const root = mkdtempSync(join(tmpdir(), 'metapi-release-contract-'));
  roots.push(root);
  mkdirSync(join(root, 'src/server/db/generated'), { recursive: true });
  mkdirSync(join(root, 'drizzle/meta'), { recursive: true });
  writeFileSync(join(root, 'src/server/db/generated/schemaContract.json'), '{"tables":{}}');
  writeFileSync(join(root, 'drizzle/meta/_journal.json'), JSON.stringify({ entries: [{ tag: '0000_initial' }] }));
  writeFileSync(join(root, 'drizzle/0000_initial.sql'), 'SELECT 1;');
  return root;
}

describe('release channel and database metadata', () => {
  it('requires exact immutable release tags and canonical package versions', () => {
    expect(validateRelease('v1.4.0', '1.4.0')).toEqual({ version: '1.4.0', channel: 'stable', prerelease: false });
    expect(validateRelease('v1.4.1-dev.12', '1.4.1-dev.12')).toEqual({ version: '1.4.1-dev.12', channel: 'development', prerelease: true });
    expect(validateRelease('v2.0.0', '2.0.0').prerelease).toBe(false);
    expect(validateRelease('v2.0.1-dev.2', '2.0.1-dev.2').prerelease).toBe(true);
    for (const [tag, version] of [['v1.4.0', '1.4.1'], ['v1.4.0-dev.1', '1.4.0'], ['dev', '1.4.0'], ['v01.4.0', '01.4.0'], ['v1.4.0-dev.0', '1.4.0-dev.0']]) {
      expect(() => validateRelease(tag, version)).toThrow();
    }
  });

  it('requires versioned image tags to match the package and accepts custom labels', () => {
    for (const tag of ['v2.0.0', '2.0.0-dev.3', 'v1.4.1-arm64', '2.0.0-rc.1', 'v1.4.0-dev.0']) {
      expect(() => validateVersionedTag(tag, '1.4.0')).toThrow(/matching package.json/);
    }
    for (const tag of ['2.0.0-dev.3', 'v2.0.0-dev.3-amd64', 'pr-689', 'preview']) {
      expect(() => validateVersionedTag(tag, '2.0.0-dev.3')).not.toThrow();
    }
  });

  it('gives bootstrap and downloaded releases identical compatibility identities', () => {
    const root = fixture();
    const bootstrap = releaseMetadata({ root, version: '1.4.0', arch: 'arm64' });
    const development = releaseMetadata({ root, version: '1.4.1-dev.2', arch: 'arm64', artifactName: 'bundle.tar.gz', artifactSha256: 'a'.repeat(64) });
    expect(development.channel).toBe('development');
    expect(development.databaseCompatibility).toEqual(bootstrap.databaseCompatibility);
    expect(development.version).toBe('1.4.1-dev.2');
  });

  it('detects data migration rewrites even when table definitions are unchanged', () => {
    const root = fixture();
    const before = readDatabaseCompatibility(root);
    writeFileSync(join(root, 'drizzle/0000_initial.sql'), 'SELECT 2;');
    const after = readDatabaseCompatibility(root);
    expect(after.schemaFingerprint).toBe(before.schemaFingerprint);
    expect(after.migrations[0].hash).not.toBe(before.migrations[0].hash);
  });

  it('ignores JSON whitespace while rejecting migration traversal', () => {
    const root = fixture();
    const before = readDatabaseCompatibility(root);
    const path = join(root, 'src/server/db/generated/schemaContract.json');
    writeFileSync(path, JSON.stringify(JSON.parse(readFileSync(path, 'utf8')), null, 2));
    expect(readDatabaseCompatibility(root)).toEqual(before);
    writeFileSync(join(root, 'drizzle/meta/_journal.json'), JSON.stringify({ entries: [{ tag: '../outside' }] }));
    expect(() => readDatabaseCompatibility(root)).toThrow('Invalid migration identity');
  });
});
