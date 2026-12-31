import { createHash } from 'node:crypto';
import { lstatSync, mkdirSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { lstat, mkdir, readFile } from 'node:fs/promises';
import { withRuntimeFileLockAsync, writeJsonAtomicAsync } from './runtime-state-async.mjs';
import { canRunDatabaseContract, normalizeDatabaseCompatibility } from './update-contract.mjs';
import { withRuntimeFileLock, writeJsonAtomic } from './runtime-state.mjs';

export function databaseDialect(env) {
  const value = String(env.DB_TYPE || 'sqlite').trim().toLowerCase();
  return value === 'postgresql' || value === 'postgres' ? 'postgres' : value === 'mysql' ? 'mysql' : 'sqlite';
}

// 迁移目标应保留相对路径。只有运行时知道应当按哪个工作目录展开。
export function normalizeSqliteTarget(value) {
  const raw = value.trim();
  if (raw.startsWith('file://')) {
    try {
      const address = new URL(raw);
      if (address.hostname && address.hostname !== 'localhost') {
        throw new Error('SQLite 文件地址必须指向本机');
      }
      // 兼容已保存的编码路径，包括编码后的分隔符。不要把含凭据的 URL 带入异常。
      return decodeURIComponent(address.pathname);
    } catch {
      throw new Error('SQLite 文件地址无效');
    }
  }
  const path = raw.startsWith('sqlite://') ? raw.slice('sqlite://'.length).trim() : raw;
  if (!path) throw new Error('SQLite 目标路径不能为空');
  // 去掉 SQLite 前缀后再验证，避免把外部连接串解析成包含凭据的本地目录。
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(path)) {
    throw new Error('SQLite 连接串不能是网络 URL，请先选择 MySQL 或 PostgreSQL');
  }
  return path;
}

export function resolveRuntimeSqlitePath(url, dataDir, cwd = process.cwd()) {
  const raw = String(url || '').trim();
  if (!raw) return resolve(cwd, dataDir || './data', 'hub.db');
  if (raw === ':memory:') return raw;
  const path = normalizeSqliteTarget(raw);
  return raw.startsWith('file://') ? path : resolve(cwd, path);
}

function databasePort(port) {
  if (!/^\d+$/.test(port) || Number(port) <= 0 || Number(port) > 65535) throw new Error('invalid database port');
  return Number(port);
}

// 同库保护比较驱动实际选择的库。高水位文件已有使用原始路径的主身份和历史别名，
// 不能用解码后的名字改写它们，也不能把某个库的字面百分号再次解码。
export function externalDatabaseIdentity(dialect, url, ssl = false, env = process.env) {
  if (dialect === 'postgres') {
    // 启用 TLS 时服务端先把 URL 序列化。否则 pg-connection-string 会对混有裸空格
    // 或无效转义的输入先执行 encodeURI，只有两位数字的转义原样保留。
    if (ssl) url = new URL(url).href;
    if (/ |%[^a-f0-9]|%[a-f0-9][^a-f0-9]/i.test(url)) url = encodeURI(url).replace(/%25(\d\d)/g, '%$1');
  }
  const address = new URL(url);
  const host = decodeURIComponent(address.hostname.replace(/^\[(.+)\]$/, '$1'));
  const path = address.pathname.slice(1);
  let endpoint;
  if (dialect === 'postgres') {
    // pg-connection-string 对路径使用 decodeURI，保留 %2F、%2B 等保留字符。
    const params = Object.fromEntries(address.searchParams);
    const database = path ? decodeURI(path) : env.PGDATABASE || params.user || decodeURIComponent(address.username)
      || env.PGUSER || (process.platform === 'win32' ? env.USERNAME : env.USER);
    endpoint = [params.host || host || env.PGHOST || 'localhost', databasePort(params.port || address.port || env.PGPORT || 5432), database];
  } else {
    // mysql2 的 URI 主机、端口和库名不会被同名查询参数覆盖。
    let socket = address.searchParams.get('socketPath');
    if (socket) {
      try { socket = JSON.parse(socket); } catch { /* mysql2 也接受未加引号的路径。 */ }
    }
    // 抽象 socket 和 Windows 命名管道不是文件路径。不存在的文件仍按工作目录消除点路径。
    if (typeof socket === 'string' && socket && !socket.includes('\0')
      && !(process.platform === 'win32' && /^\\\\[.?]\\pipe\\/i.test(socket))) {
      try { socket = realpathSync.native(socket); } catch { socket = resolve(socket); }
      // 硬链接没有共同的规范路径。设备号和 inode 只用于本次比较，不能持久化到高水位。
      try {
        const { dev, ino } = statSync(socket, { bigint: true });
        if (dev > 0n && ino > 0n) socket = `file:${dev}:${ino}`;
      } catch { /* 无法取得文件标识时沿用规范化路径。 */ }
    }
    endpoint = [socket || host || 'localhost', socket ? null : databasePort(address.port || 3306), decodeURIComponent(path)];
  }
  return createHash('sha256').update(JSON.stringify([dialect, ...endpoint])).digest('hex');
}

function databaseLocation(env, cwd) {
  const dialect = databaseDialect(env);
  const url = String(env.DB_URL || '').trim();
  if (dialect === 'sqlite' && url === ':memory:') return null;
  if (!url && !env.DATA_DIR) return null;
  const sqlite = dialect === 'sqlite';
  const database = sqlite ? resolveRuntimeSqlitePath(url, env.DATA_DIR, cwd) : url;
  const directory = sqlite ? dirname(database) : resolve(cwd, env.DATA_DIR || './data');
  let identityInput = database;
  const aliases = [];
  if (!sqlite) {
    const address = new URL(database);
    if (dialect === 'postgres' && address.protocol === 'postgresql:') address.protocol = 'postgres:';
    address.password = '';
    if (address.pathname && address.pathname !== '/') address.username = '';
    // 接受既有未规范化记录，避免升级身份算法丢失已保存的高水位。
    const legacy = new URL(address);
    legacy.search = ''; legacy.hash = '';
    const port = address.searchParams.get('port') || address.port || (dialect === 'postgres' ? env.PGPORT || '5432' : '3306');
    const defaultPort = dialect === 'postgres' ? '5432' : '3306';
    address.port = String(databasePort(port));
    if ((legacy.port || Number(port) === Number(defaultPort))
      && !address.searchParams.has('host') && !address.searchParams.has('port')) aliases.push(legacy.href);
    if (dialect === 'postgres') {
      const host = address.searchParams.get('host') || address.hostname || env.PGHOST || 'localhost';
      // Unix socket URL 使用明确host查询身份，不伪装成TCP目标。
      if (host.startsWith('/')) address.hostname = 'localhost';
      else address.hostname = host;
      const name = address.pathname.slice(1) || env.PGDATABASE || decodeURIComponent(new URL(database).username) || env.PGUSER || env.USER;
      if (name) { address.pathname = '/' + name; address.username = ''; }
      address.search = host.startsWith('/') ? `?host=${encodeURIComponent(host)}` : '';
    } else address.search = '';
    address.hash = '';
    aliases.push(address.href);
    if (address.port === defaultPort) address.port = '';
    identityInput = address.href;
  }
  const hash = (input) => createHash('sha256').update(`${dialect}:${input}`).digest('hex');
  const identity = hash(identityInput);
  return { directory, identity, identities: [...new Set([identity, ...aliases.map(hash)])] };
}
export function databaseFloorPath(env = process.env, cwd = process.cwd()) {
  const location = databaseLocation(env, cwd);
  return location ? join(location.directory, `.metapi-database-floor-${location.identity}.json`) : null;
}

function readFloor(path, identities) {
  let details;
  try { details = lstatSync(path); } catch (error) { if (error?.code === 'ENOENT') return null; throw error; }
  if (!details.isFile() || details.isSymbolicLink()) throw new Error('database compatibility state is unsafe');
  const payload = JSON.parse(readFileSync(path, 'utf8'));
  if (payload.databaseIdentity && !identities?.includes(payload.databaseIdentity)) return null;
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
function floorLocations(runtime, env) {
  const location = databaseLocation(env, process.cwd());
  if (databaseDialect(env) === 'sqlite' && String(env.DB_URL || '').trim() === ':memory:') return { paths: [], identities: [] };
  return { paths: [join(runtime, 'database-state.json'), ...(location?.identities || []).map((identity) => join(location.directory, `.metapi-database-floor-${identity}.json`))], identities: location?.identities };
}
export function readDatabaseHighWater(runtime, env = process.env) {
  const { paths, identities } = floorLocations(runtime, env);
  return paths.reduce((high, path) => highest(high, readFloor(path, identities)), null);
}
export async function readDatabaseHighWaterAsync(runtime, env = process.env) {
  const { paths, identities } = floorLocations(runtime, env);
  let high = null;
  for (const path of paths) {
    let details;
    try { details = await lstat(path); } catch (error) { if (error?.code === 'ENOENT') continue; throw error; }
    if (!details.isFile() || details.isSymbolicLink()) throw new Error('database compatibility state is unsafe');
    const payload = JSON.parse(await readFile(path, 'utf8'));
    if (payload.databaseIdentity && !identities?.includes(payload.databaseIdentity)) continue;
    const value = normalizeDatabaseCompatibility(payload.databaseCompatibility);
    if (!value) throw new Error('database compatibility state is invalid');
    high = highest(high, value);
  }
  return high;
}
export function recordDatabaseAttempt(runtime, manifest, phase, env = process.env) {
  if (!manifest.databaseCompatibility || (databaseDialect(env) === 'sqlite' && String(env.DB_URL || '').trim() === ':memory:')) return;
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

export async function recordDatabaseAttemptAsync(runtime, manifest, phase, env = process.env) {
  if (!manifest.databaseCompatibility || (databaseDialect(env) === 'sqlite' && String(env.DB_URL || '').trim() === ':memory:')) return;
  const dataPath = databaseFloorPath(env);
  const location = databaseLocation(env, process.cwd());
  const record = { schemaVersion: 1, databaseIdentity: location?.identity, version: manifest.version, databaseCompatibility: manifest.databaseCompatibility, phase, updatedAt: new Date().toISOString() };
  const directory = dataPath ? dirname(dataPath) : runtime;
  await mkdir(directory, { recursive: true });
  await withRuntimeFileLockAsync(directory, 'database-floor', async () => {
    const high = await readDatabaseHighWaterAsync(runtime, env);
    if (!canRunDatabaseContract(manifest.databaseCompatibility, high, true)) throw new Error('DATABASE_INCOMPATIBLE: database floor cannot be lowered');
    if (dataPath) await writeJsonAtomicAsync(dataPath, record);
    await mkdir(runtime, { recursive: true });
    await writeJsonAtomicAsync(join(runtime, 'database-state.json'), record);
  });
}
