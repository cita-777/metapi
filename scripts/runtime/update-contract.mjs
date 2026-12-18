/** Shared by the release builder, server, browser and immutable Docker runner. */
export const RELEASE_NODE_MAJOR = 26;

export function isUpdateTaskId(value) {
  return typeof value === 'string' && value !== '.' && value !== '..' && /^[a-zA-Z0-9._-]{1,96}$/.test(value);
}

export function parseReleaseVersion(input) {
  if (typeof input !== 'string') return null;
  const raw = input.trim();
  const match = /^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-dev\.([1-9]\d*))?$/.exec(raw);
  if (!match) return null;
  const [major, minor, patch] = match.slice(1, 4).map(Number);
  const development = match[4] === undefined ? null : Number(match[4]);
  if (![major, minor, patch, ...(development === null ? [] : [development])].every(Number.isSafeInteger)) return null;
  const normalized = `${major}.${minor}.${patch}${development === null ? '' : `-dev.${development}`}`;
  return { raw, normalized, major, minor, patch, development, channel: development === null ? 'stable' : 'development' };
}

export function compareReleaseVersions(left, right) {
  const a = typeof left === 'string' ? parseReleaseVersion(left) : left;
  const b = typeof right === 'string' ? parseReleaseVersion(right) : right;
  if (!a || !b) return null;
  for (const key of ['major', 'minor', 'patch']) {
    if (a[key] !== b[key]) return Math.sign(a[key] - b[key]);
  }
  if (a.development === b.development) return 0;
  if (a.development === null) return 1;
  if (b.development === null) return -1;
  return Math.sign(a.development - b.development);
}

export function releaseChannel(version) {
  return parseReleaseVersion(version)?.channel ?? null;
}

export function normalizeDatabaseCompatibility(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || !/^[a-f0-9]{64}$/.test(value.schemaFingerprint) || !Array.isArray(value.migrations)) return null;
  const seen = new Set();
  const migrations = [];
  for (const item of value.migrations) {
    if (!item || typeof item.id !== 'string' || !/^[a-zA-Z0-9_-]+$/.test(item.id)
      || seen.has(item.id) || typeof item.hash !== 'string' || !/^[a-f0-9]{64}$/.test(item.hash)) return null;
    seen.add(item.id);
    migrations.push({ id: item.id, hash: item.hash });
  }
  return { schemaFingerprint: value.schemaFingerprint, migrations };
}

/** Migration prefixes include content hashes: a historical data migration cannot be silently rewritten. */
export function canRunDatabaseContract(target, highWater, allowForward = false) {
  const next = normalizeDatabaseCompatibility(target);
  const current = normalizeDatabaseCompatibility(highWater);
  if (!current) return !highWater && (!!next || !target);
  if (!next || next.migrations.length < current.migrations.length) return false;
  if (!current.migrations.every((migration, index) => next.migrations[index]?.id === migration.id
    && next.migrations[index]?.hash === migration.hash)) return false;
  if (next.schemaFingerprint === current.schemaFingerprint && next.migrations.length === current.migrations.length) return true;
  return allowForward && next.migrations.length > current.migrations.length;
}
