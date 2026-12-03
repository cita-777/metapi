import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { lstatSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { isUpdateTaskId, parseReleaseVersion } from './update-contract.mjs';

export function processIdentity(pid) {
  if (!Number.isSafeInteger(pid) || pid <= 0) throw new Error('invalid process id');
  try {
    if (process.platform === 'linux') {
      const stat = readFileSync(`/proc/${pid}/stat`, 'utf8');
      return `${readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim()}:${stat.slice(stat.lastIndexOf(')') + 2).split(' ')[19]}`;
    }
    if (process.platform === 'win32') {
      return execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', '(Get-Process -Id ([int]$env:METAPI_LOCK_PID) -ErrorAction Stop).StartTime.ToUniversalTime().Ticks'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], env: { ...process.env, METAPI_LOCK_PID: String(pid) } }).trim();
    }
    return execFileSync('ps', ['-o', 'lstart=', '-p', String(pid)], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
  } catch (error) {
    try { process.kill(pid, 0); } catch (probe) { if (probe?.code === 'ESRCH') return null; }
    throw error;
  }
}
const ownIdentity = processIdentity(process.pid);
const pause = new Int32Array(new SharedArrayBuffer(4));

export function writeJsonAtomic(path, value) {
  const temporary = `${path}.tmp-${process.pid}-${randomUUID()}`;
  try {
    writeFileSync(temporary, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
    renameSync(temporary, path);
  } finally {
    rmSync(temporary, { force: true });
  }
}

// 每个竞争者只修改自己的文件。Bakery 的 choosing/ticket 顺序避免 stale owner
// 被替换后遭另一个回收者误删；退出的进程不会阻塞后来的请求。
// callback 必须同步完成；异步调用方使用 withRuntimeFileLockAsync。
export function withRuntimeFileLock(runtime, name, callback, timeoutMs = 10_000) {
  mkdirSync(runtime, { recursive: true });
  const runtimeDetails = lstatSync(runtime);
  if (!runtimeDetails.isDirectory() || runtimeDetails.isSymbolicLink()) throw new Error('unsafe runtime root');
  const directory = join(runtime, `.locks-${name}`);
  mkdirSync(directory, { recursive: true, mode: 0o700 });
  const details = lstatSync(directory);
  if (!details.isDirectory() || details.isSymbolicLink()) throw new Error('unsafe runtime lock directory');
  const token = `${process.pid}-${randomUUID()}`;
  const path = join(directory, `${token}.json`);
  const deadline = Date.now() + timeoutMs;
  const owner = { pid: process.pid, identity: ownIdentity, token, ticket: 0 };
  const contenders = () => readdirSync(directory).filter((entry) => entry.endsWith('.json')).flatMap((entry) => {
    const candidate = join(directory, entry);
    let record;
    try { record = JSON.parse(readFileSync(candidate, 'utf8')); } catch (error) {
      if (error?.code === 'ENOENT') return [];
      throw error;
    }
    if (!Number.isSafeInteger(record.pid) || record.pid <= 0 || !Number.isSafeInteger(record.ticket)
      || record.ticket < 0 || `${record.token}.json` !== entry) throw new Error('invalid runtime lock owner');
    try { process.kill(record.pid, 0); } catch (error) {
      if (error?.code !== 'ESRCH') throw error;
      // 不回收共享名字；每个 token 永不复用。
      rmSync(candidate, { force: true });
      return [];
    }
    if (record.identity !== (record.pid === process.pid ? ownIdentity : processIdentity(record.pid))) {
      rmSync(candidate, { force: true });
      return [];
    }
    return [record];
  });
  writeJsonAtomic(path, owner);
  try {
    owner.ticket = Math.max(0, ...contenders().map((entry) => entry.ticket)) + 1;
    if (!Number.isSafeInteger(owner.ticket)) throw new Error('runtime lock ticket overflow');
    writeJsonAtomic(path, owner);
    while (contenders().some((entry) => entry.token !== token && (entry.ticket === 0
      || entry.ticket < owner.ticket || (entry.ticket === owner.ticket && entry.token < token)))) {
      if (Date.now() >= deadline) throw new Error('runtime state lock timed out');
      Atomics.wait(pause, 0, 0, 5);
    }
    if (callback.constructor?.name === 'AsyncFunction') throw new TypeError('runtime lock callback must be synchronous');
    const result = callback();
    if (result && typeof result.then === 'function') throw new TypeError('runtime lock callback must be synchronous');
    return result;
  } finally {
    rmSync(path, { force: true });
  }
}

export function readRuntimeJson(path, normalize = (value) => value) {
  let details;
  try { details = lstatSync(path); } catch (error) {
    if (error?.code === 'ENOENT') return null;
    throw error;
  }
  let result = null;
  if (details.isFile() && !details.isSymbolicLink()) {
    // IO 失败必须传播；只有 JSON 或契约损坏才清理。
    const contents = readFileSync(path, 'utf8');
    let value;
    try { value = JSON.parse(contents); } catch (error) {
      if (!(error instanceof SyntaxError)) throw error;
    }
    result = value === undefined ? null : normalize(value);
  }
  if (result === null) rmSync(path, { force: true, recursive: details.isDirectory() && !details.isSymbolicLink() });
  return result;
}

export function normalizePending(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const string = (input) => typeof input === 'string' ? input.trim() : '';
  const target = typeof value.targetVersion === 'string' ? parseReleaseVersion(value.targetVersion) : null;
  const previous = typeof value.previousVersion === 'string' ? parseReleaseVersion(value.previousVersion) : null;
  const timestamp = (input) => string(input) && Number.isFinite(Date.parse(input));
  if (value.schemaVersion !== 1 || !target || (value.previousVersion !== null && !previous)
    || !isUpdateTaskId(string(value.taskId))
    || !['downloading', 'staging', 'switching', 'restarting', 'health-check'].includes(value.phase)
    || !['install', 'manual-rollback', 'bootstrap'].includes(value.reason)
    || !Number.isSafeInteger(value.rollbackBudget) || value.rollbackBudget < 0 || value.rollbackBudget > 1
    || !timestamp(value.createdAt) || !timestamp(value.updatedAt)
    || (value.rollbackApplied !== undefined && typeof value.rollbackApplied !== 'boolean')) return null;
  return { schemaVersion: 1, taskId: string(value.taskId), targetVersion: target.normalized,
    previousVersion: previous?.normalized ?? null, phase: value.phase, reason: value.reason,
    rollbackBudget: value.rollbackBudget, createdAt: string(value.createdAt), updatedAt: string(value.updatedAt),
    ...(value.rollbackApplied === undefined ? {} : { rollbackApplied: value.rollbackApplied }) };
}

export function readPending(runtime) {
  return withRuntimeFileLock(runtime, 'pending', () => readRuntimeJson(join(runtime, 'pending.json'), normalizePending));
}
export function writePending(runtime, input) {
  const next = normalizePending(input);
  if (!next) throw new Error('invalid update center pending state');
  return withRuntimeFileLock(runtime, 'pending', () => { writeJsonAtomic(join(runtime, 'pending.json'), next); return next; });
}
export function removePending(runtime) {
  return withRuntimeFileLock(runtime, 'pending', () => rmSync(join(runtime, 'pending.json'), { recursive: true, force: true }));
}
export function patchRuntimeState(runtime, patch) {
  return withRuntimeFileLock(runtime, 'state', () => {
    const path = join(runtime, 'state.json');
    const current = readRuntimeJson(path) || {};
    const next = { ...current, ...patch, schemaVersion: 1, updatedAt: patch.updatedAt ?? new Date().toISOString() };
    writeJsonAtomic(path, next);
    return next;
  });
}


export function acquireRuntimeUpdateLock(runtime, taskId) {
  const path = join(runtime, '.update.lock');
  const token = randomUUID();
  withRuntimeFileLock(runtime, 'update-owner', () => {
    let owner = null;
    try { owner = JSON.parse(readFileSync(path, 'utf8')); } catch (error) {
      if (error?.code !== 'ENOENT' && !(error instanceof SyntaxError)) throw error;
    }
    if (owner) {
      let live = false;
      if (Number.isSafeInteger(owner.pid) && owner.pid > 0) {
        const identity = processIdentity(owner.pid);
        live = identity !== null && (!owner.identity || owner.identity === identity);
      }
      if (live) { const error = new Error('an update is already in progress'); error.code = 'UPDATE_IN_PROGRESS'; error.owner = owner; throw error; }
    }
    // 完整 owner 通过 rename 发布，进程退出不会留下未初始化的共享文件。
    writeJsonAtomic(path, { taskId, pid: process.pid, identity: ownIdentity, token, acquiredAt: new Date().toISOString() });
  });
  let released = false;
  return () => {
    if (released) return;
    withRuntimeFileLock(runtime, 'update-owner', () => {
      let owner;
      try { owner = JSON.parse(readFileSync(path, 'utf8')); } catch (error) { if (error?.code === 'ENOENT') return; throw error; }
      if (owner.token === token) rmSync(path, { force: true });
    });
    released = true;
  };
}
