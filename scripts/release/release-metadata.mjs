import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { normalizeDatabaseCompatibility, parseReleaseVersion, RELEASE_NODE_MAJOR } from '../runtime/update-contract.mjs';

const digest = (value) => createHash('sha256').update(value).digest('hex');

export function readDatabaseCompatibility(root) {
  const contract = JSON.parse(readFileSync(join(root, 'src/server/db/generated/schemaContract.json'), 'utf8'));
  const journal = JSON.parse(readFileSync(join(root, 'drizzle/meta/_journal.json'), 'utf8'));
  const migrations = journal.entries.map(({ tag }) => {
    if (typeof tag !== 'string' || !/^[a-zA-Z0-9_-]+$/.test(tag)) throw new Error('Invalid migration identity');
    return { id: tag, hash: digest(readFileSync(join(root, 'drizzle', `${tag}.sql`))) };
  });
  const result = normalizeDatabaseCompatibility({ schemaFingerprint: digest(JSON.stringify(contract)), migrations });
  if (!result) throw new Error('Invalid database compatibility contract');
  return result;
}

/**
 * @param {{ root: string, version: string, arch: string, artifactName?: string | null, artifactSha256?: string | null }} input
 */
export function releaseMetadata({ root, version, arch, artifactName = null, artifactSha256 = null }) {
  const parsed = parseReleaseVersion(version);
  if (!parsed) throw new Error(`Invalid release version: ${version}`);
  if (!['amd64', 'arm64'].includes(arch)) throw new Error(`Invalid release architecture: ${arch}`);
  return {
    schemaVersion: 1,
    version: parsed.normalized,
    channel: parsed.channel,
    platform: 'linux',
    arch,
    nodeMajor: RELEASE_NODE_MAJOR,
    entrypoint: 'dist/server/index.js',
    migrationEntrypoint: 'dist/server/db/migrate.js',
    artifactName,
    artifactSha256,
    gitSha: String(process.env.GITHUB_SHA || '').trim() || null,
    databaseCompatibility: readDatabaseCompatibility(root),
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const root = resolve(process.cwd());
  const { version } = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
  const destination = process.argv[2];
  if (!destination) throw new Error('Expected bootstrap release.json destination');
  writeFileSync(destination, `${JSON.stringify(releaseMetadata({ root, version, arch: process.env.TARGETARCH }), null, 2)}\n`);
}
