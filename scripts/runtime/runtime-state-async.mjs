import { execFile } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { lstat, mkdir, readdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { normalizePending } from './runtime-state.mjs';

const execute = promisify(execFile);
async function processIdentity(pid) {
  if (!Number.isSafeInteger(pid) || pid <= 0) throw new Error('invalid process id');
  try {
    if (process.platform === 'linux') {
      const [stat, boot] = await Promise.all([readFile(`/proc/${pid}/stat`, 'utf8'), readFile('/proc/sys/kernel/random/boot_id', 'utf8')]);
      return `${boot.trim()}:${stat.slice(stat.lastIndexOf(')') + 2).split(' ')[19]}`;
    }
    const result = process.platform === 'win32'
      ? await execute('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', '(Get-Process -Id ([int]$env:METAPI_LOCK_PID) -ErrorAction Stop).StartTime.ToUniversalTime().Ticks'], { env: { ...process.env, METAPI_LOCK_PID: String(pid) } })
      : await execute('ps', ['-o', 'lstart=', '-p', String(pid)]);
    return result.stdout.trim();
  } catch (error) {
    try { process.kill(pid, 0); } catch (probe) { if (probe?.code === 'ESRCH') return null; }
    throw error;
  }
}
let identityPromise;
const ownIdentity = () => identityPromise ??= processIdentity(process.pid);

export async function writeJsonAtomicAsync(path, value) {
  const temporary = `${path}.tmp-${process.pid}-${randomUUID()}`;
  try {
    await writeFile(temporary, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
    await rename(temporary, path);
  } finally { await rm(temporary, { force: true }); }
}

// 与同步 Runner 使用相同的 choosing/ticket 协议；等待和 IO 均让出事件循环。
export async function withRuntimeFileLockAsync(runtime, name, callback, timeoutMs = 10_000) {
  await mkdir(runtime, { recursive: true });
  const rootDetails = await lstat(runtime);
  if (!rootDetails.isDirectory() || rootDetails.isSymbolicLink()) throw new Error('unsafe runtime root');
  const directory = join(runtime, `.locks-${name}`);
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const details = await lstat(directory);
  if (!details.isDirectory() || details.isSymbolicLink()) throw new Error('unsafe runtime lock directory');
  const token = `${process.pid}-${randomUUID()}`;
  const path = join(directory, `${token}.json`);
  const identity = await ownIdentity();
  const owner = { pid: process.pid, identity, token, ticket: 0 };
  const deadline = Date.now() + timeoutMs;
  const contenders = async () => {
    const records = [];
    for (const entry of (await readdir(directory)).filter((entry) => entry.endsWith('.json'))) {
      const candidate = join(directory, entry);
      let record;
      try { record = JSON.parse(await readFile(candidate, 'utf8')); }
      catch (error) { if (error?.code === 'ENOENT') continue; throw error; }
      if (!Number.isSafeInteger(record.pid) || record.pid <= 0 || !Number.isSafeInteger(record.ticket)
        || record.ticket < 0 || `${record.token}.json` !== entry) throw new Error('invalid runtime lock owner');
      let alive = true;
      try { process.kill(record.pid, 0); } catch (error) { if (error?.code !== 'ESRCH') throw error; alive = false; }
      if (!alive || record.identity !== (record.pid === process.pid ? identity : await processIdentity(record.pid))) {
        await rm(candidate, { force: true });
        continue;
      }
      records.push(record);
    }
    return records;
  };
  await writeJsonAtomicAsync(path, owner);
  try {
    owner.ticket = Math.max(0, ...(await contenders()).map((entry) => entry.ticket)) + 1;
    if (!Number.isSafeInteger(owner.ticket)) throw new Error('runtime lock ticket overflow');
    await writeJsonAtomicAsync(path, owner);
    while ((await contenders()).some((entry) => entry.token !== token && (entry.ticket === 0
      || entry.ticket < owner.ticket || (entry.ticket === owner.ticket && entry.token < token)))) {
      if (Date.now() >= deadline) throw new Error('runtime state lock timed out');
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
    return await callback();
  } finally { await rm(path, { force: true }); }
}

export async function readRuntimeJsonAsync(path, normalize = (value) => value, cleanup = false) {
  let details;
  try { details = await lstat(path); } catch (error) { if (error?.code === 'ENOENT') return null; throw error; }
  let result = null;
  if (details.isFile() && !details.isSymbolicLink()) {
    let contents;
    try { contents = await readFile(path, 'utf8'); } catch (error) { if (!cleanup && error?.code === 'ENOENT') return null; throw error; }
    let value;
    try { value = JSON.parse(contents); } catch (error) { if (!(error instanceof SyntaxError)) throw error; }
    result = value === undefined ? null : normalize(value);
  }
  // 观察者只读完整原子快照；损坏清理仅允许在持锁事务内执行。
  if (cleanup && result === null) await rm(path, { force: true, recursive: details.isDirectory() && !details.isSymbolicLink() });
  return result;
}
export function readPendingAsync(runtime) {
  return withRuntimeFileLockAsync(runtime, 'pending', () => readRuntimeJsonAsync(join(runtime, 'pending.json'), normalizePending, true));
}
export function writePendingAsync(runtime, input) {
  const next = normalizePending(input);
  if (!next) throw new Error('invalid update center pending state');
  return withRuntimeFileLockAsync(runtime, 'pending', async () => { await writeJsonAtomicAsync(join(runtime, 'pending.json'), next); return next; });
}
export function removePendingAsync(runtime) {
  return withRuntimeFileLockAsync(runtime, 'pending', () => rm(join(runtime, 'pending.json'), { recursive: true, force: true }));
}
export function patchRuntimeStateAsync(runtime, patch) {
  return withRuntimeFileLockAsync(runtime, 'state', async () => {
    const path = join(runtime, 'state.json');
    const current = await readRuntimeJsonAsync(path, undefined, true) || {};
    const next = { ...current, ...patch, schemaVersion: 1, updatedAt: patch.updatedAt ?? new Date().toISOString() };
    await writeJsonAtomicAsync(path, next);
    return next;
  });
}
export async function acquireRuntimeUpdateLockAsync(runtime, taskId) {
  const path = join(runtime, '.update.lock');
  const token = randomUUID();
  await withRuntimeFileLockAsync(runtime, 'update-owner', async () => {
    let owner;
    try { owner = JSON.parse(await readFile(path, 'utf8')); } catch (error) {
      if (error?.code !== 'ENOENT' && !(error instanceof SyntaxError)) throw error;
    }
    if (owner && Number.isSafeInteger(owner.pid) && owner.pid > 0) {
      const identity = await processIdentity(owner.pid);
      if (identity !== null && (!owner.identity || owner.identity === identity)) {
        const error = new Error('an update is already in progress'); error.code = 'UPDATE_IN_PROGRESS'; error.owner = owner; throw error;
      }
    }
    await writeJsonAtomicAsync(path, { taskId, pid: process.pid, identity: await ownIdentity(), token, acquiredAt: new Date().toISOString() });
  });
  let released = false;
  return async () => {
    if (released) return;
    await withRuntimeFileLockAsync(runtime, 'update-owner', async () => {
      let owner;
      try { owner = JSON.parse(await readFile(path, 'utf8')); } catch (error) { if (error?.code === 'ENOENT') return; throw error; }
      if (owner.token === token) await rm(path, { force: true });
    });
    released = true;
  };
}
