import { createHash } from 'node:crypto';
import { lstatSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canRunDatabaseContract, normalizeDatabaseCompatibility } from './update-contract.mjs';
import { withRuntimeFileLock, writeJsonAtomic } from './runtime-state.mjs';

export function databaseDialect(env) {
  const value = String(env.DB_TYPE || 'sqlite').trim().toLowerCase();
  return value === 'postgresql' || value === 'postgres' ? 'postgres' : value === 'mysql' ? 'mysql' : 'sqlite';
}

function databaseLocation(env, cwd) {
  const dialect = databaseDialect(env);
  const url = String(env.DB_URL || '').trim();
  if (url === ':memory:' || (!url && !env.DATA_DIR)) return null;
  const sqlite = dialect === 'sqlite';
  const database = sqlite ? url.startsWith('file://') ? fileURLToPath(url)
    : resolve(cwd, url ? url.replace(/^sqlite:\/\//, '').trim() : join(env.DATA_DIR, 'hub.db')) : url;
  const directory = sqlite ? dirname(database) : resolve(cwd, env.DATA_DIR || './data');
  let identityInput = database;
  if (!sqlite) {
    const address = new URL(database);
    if (dialect === 'postgres' && address.protocol === 'postgresql:') address.protocol = 'postgres:';
    address.password = '';
    if (address.pathname && address.pathname !== '/') address.username = '';
    address.search = ''; address.hash = '';
    identityInput = address.href;
  }
  const identity = createHash('sha256').update(`${dialect}:${identityInput}`).digest('hex');
  return { directory, identity };
}
export function databaseFloorPath(env = process.env, cwd = process.cwd()) {
  const location = databaseLocation(env, cwd);
  return location ? join(location.directory, `.metapi-database-floor-${location.identity}.json`) : null;
}

function readFloor(path, identity) {
  let details;
  try { details = lstatSync(path); } catch (error) { if (error?.code === 'ENOENT') return null; throw error; }
  if (!details.isFile() || details.isSymbolicLink()) throw new Error('database compatibility state is unsafe');
  const payload = JSON.parse(readFileSync(path, 'utf8'));
  if (payload.databaseIdentity && payload.databaseIdentity !== identity) return null;
  const value = normalizeDatabaseCompatibility(payload.databaseCompatibility);
  if (!value) throw new Error('database compatibility state is invalid');
  return value;
}
function highest(left, right) {
  if (!left) return right;
  if (!right) return left;
  if (canRunDatabaseContract(left, right, true)) return left;
  if (canRunDatabaseContract(right, left, true)) return right;
  throw new Error('database compatibility records disagree');
}
export function readDatabaseHighWater(runtime, env = process.env) {
  const dataPath = databaseFloorPath(env);
  const identity = databaseLocation(env, process.cwd())?.identity;
  const runtimeFloor = readFloor(join(runtime, 'database-state.json'), identity);
  return highest(runtimeFloor, dataPath ? readFloor(dataPath, identity) : null);
}
export function recordDatabaseAttempt(runtime, manifest, phase, env = process.env) {
  if (!manifest.databaseCompatibility) return;
  const dataPath = databaseFloorPath(env);
  const record = { schemaVersion: 1, databaseIdentity: databaseLocation(env, process.cwd())?.identity, version: manifest.version, databaseCompatibility: manifest.databaseCompatibility,
    phase, updatedAt: new Date().toISOString() };
  const save = () => {
    const high = readDatabaseHighWater(runtime, env);
    if (!canRunDatabaseContract(manifest.databaseCompatibility, high, true)) throw new Error('DATABASE_INCOMPATIBLE: database floor cannot be lowered');
    // 先写随数据备份的副本，任何部分成功都保留更高的契约。
    if (dataPath) writeJsonAtomic(dataPath, record);
    writeJsonAtomic(join(runtime, 'database-state.json'), record);
  };
  const directory = dataPath ? dirname(dataPath) : runtime;
  mkdirSync(directory, { recursive: true });
  return withRuntimeFileLock(directory, 'database-floor', save);
}
