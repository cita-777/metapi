import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, mkdir, readdir, readFile, writeFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { afterEach, describe, expect, it, vi } from 'vitest';

const faults = vi.hoisted(() => ({ read: null as string | null }));
vi.mock('node:fs', async () => {
  const actual = await vi.importActual<typeof import('node:fs')>('node:fs');
  return { ...actual, readFileSync: (...args: Parameters<typeof actual.readFileSync>) => {
    if (args[0] === faults.read) throw Object.assign(new Error('temporary read error'), { code: 'EIO' });
    return actual.readFileSync(...args);
  } };
});
import { normalizePending, patchRuntimeState, readPending, writePending, acquireRuntimeUpdateLock, withRuntimeFileLock, readRuntimeJson, writeJsonAtomic } from './runtime-state.mjs';
const roots: string[] = [];
async function root() { const value = await mkdtemp(join(tmpdir(), 'runtime-lock-')); roots.push(value); return value; }
afterEach(async () => { faults.read = null; for (const path of roots.splice(0)) await rm(path, { recursive: true, force: true }); });
const pending = { schemaVersion: 1, taskId: 'task', targetVersion: '1.2.0', previousVersion: null, phase: 'switching', reason: 'install', rollbackBudget: 1, createdAt: '2026-01-01T00:00:00Z', updatedAt: '2026-01-01T00:00:00Z' };

describe('shared runtime state', () => {
  it.each(['', ' ', undefined, 1])('rejects invalid previousVersion %s in both readers', (previousVersion) => {
    expect(normalizePending({ ...pending, previousVersion })).toBeNull();
    expect(normalizePending(pending)).not.toBeNull();
  });
  it.each(['pending.json', 'state.json'])('preserves %s on IO failure', async (file) => {
    const runtime = await root(); const path = join(runtime, file);
    const original = JSON.stringify(file === 'pending.json' ? pending : { taskId: 'keep', restartPending: true });
    await writeFile(path, original); faults.read = path;
    expect(() => file === 'pending.json' ? readPending(runtime) : patchRuntimeState(runtime, { lastCheckedAt: 'new' })).toThrow('temporary read error');
    expect(await readFile(path, 'utf8')).toBe(original);
  });
  it('reclaims only abandoned contender identities', async () => {
    const runtime = await root();
    const dir = join(runtime, '.locks-state'); await mkdir(dir);
    await writeFile(join(dir, 'stale.json'), JSON.stringify({ pid: process.pid, identity: 'previous-boot', token: 'stale', ticket: 0 }));
    expect(() => patchRuntimeState(runtime, { taskId: 'new' })).not.toThrow();
    expect(JSON.parse(await readFile(join(runtime, 'state.json'), 'utf8')).taskId).toBe('new');
  });
  it('serializes simultaneous read/modify/write operations from independent processes', async () => {
    const runtime = await root();
    const moduleUrl = new URL('./runtime-state.mjs', import.meta.url).href;
    const children = Array.from({ length: 3 }, (_, index) => spawn(process.execPath, ['--input-type=module', '-e', `
      import { join } from 'node:path';
      const [moduleUrl, runtime, index] = process.argv.slice(1);
      const { withRuntimeFileLock, readRuntimeJson, writeJsonAtomic, patchRuntimeState } = await import(moduleUrl);
      process.send('ready');
      process.once('message', () => {
        for (let i=0; i<12; i++) {
          withRuntimeFileLock(runtime, 'state', () => {
            const path = join(runtime, 'state.json');
            const state = readRuntimeJson(path) || {};
            Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2);
            writeJsonAtomic(path, { ...state, count: (state.count || 0) + 1 });
          });
          patchRuntimeState(runtime, { ['field' + index]: true });
        }
        process.disconnect();
      });`, moduleUrl, runtime, String(index)], { stdio: ['ignore', 'ignore', 'pipe', 'ipc'] }));
    const exits = children.map((child) => once(child, 'exit'));
    let stderr = ''; children.forEach((child) => child.stderr!.on('data', (chunk) => { stderr += chunk; }));
    try {
      await Promise.all(children.map((child) => once(child, 'message')));
      children.forEach((child) => child.send('go'));
      expect((await Promise.all(exits)).map(([code]) => code), stderr).toEqual([0, 0, 0]);
      expect(JSON.parse(await readFile(join(runtime, 'state.json'), 'utf8'))).toMatchObject({ count: 36, field0: true, field1: true, field2: true });
    } finally { children.forEach((child) => child.kill('SIGKILL')); }
  }, 30_000);
  it('does not delete a valid pending replacement queued during corrupt-record cleanup', async () => {
    const runtime = await root(); await writeFile(join(runtime, 'pending.json'), '{}');
    const moduleUrl = new URL('./runtime-state.mjs', import.meta.url).href;
    const cleaner = spawn(process.execPath, ['--input-type=module', '-e', `
      import { join } from 'node:path'; import { existsSync } from 'node:fs';
      const [moduleUrl, runtime] = process.argv.slice(1);
      const { withRuntimeFileLock, readRuntimeJson } = await import(moduleUrl);
      withRuntimeFileLock(runtime, 'pending', () => readRuntimeJson(join(runtime, 'pending.json'), () => {
        process.send('read'); const deadline = Date.now() + 10000;
        while (!existsSync(join(runtime, 'release-cleaner'))) {
          if (Date.now() > deadline) throw new Error('test barrier timed out');
          Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
        }
        return null;
      })); process.disconnect();`, moduleUrl, runtime], { stdio: ['ignore', 'ignore', 'pipe', 'ipc'] });
    const cleaned = once(cleaner, 'exit');
    let writer: ReturnType<typeof spawn> | undefined;
    try {
      await once(cleaner, 'message');
      writer = spawn(process.execPath, ['--input-type=module', '-e', `
        const [moduleUrl, runtime, pending] = process.argv.slice(1);
        const { writePending } = await import(moduleUrl);
        writePending(runtime, JSON.parse(pending));`, moduleUrl, runtime, JSON.stringify(pending)], { stdio: 'ignore' });
      const written = once(writer, 'exit');
      // 两个真实进程的owner均存在，证明writer确实已进入争用，而不是依赖调度延迟。
      await vi.waitFor(async () => expect((await readdir(join(runtime, '.locks-pending'))).filter((entry) => entry.endsWith('.json'))).toHaveLength(2), { timeout: 5000 });
      await writeFile(join(runtime, 'release-cleaner'), 'go');
      expect((await cleaned)[0]).toBe(0); expect((await written)[0]).toBe(0);
      expect(readPending(runtime)).toMatchObject({ taskId: 'task' });
    } finally { cleaner.kill('SIGKILL'); writer?.kill('SIGKILL'); }
  });
  it('rejects async callbacks before invoking them in the synchronous lock API', async () => {
    const runtime = await root(); const invoked = vi.fn();
    const callback = async () => { invoked(); return 'unsafe'; };
    // @ts-expect-error synchronous lock must reject Promise-returning callbacks
    expect(() => withRuntimeFileLock(runtime, 'state', callback)).toThrow('synchronous');
    expect(invoked).not.toHaveBeenCalled();
  });
  it('recovers incomplete owners and reused process IDs without breaking live ownership', async () => {
    const runtime = await root(); const path = join(runtime, '.update.lock');
    for (const owner of ['', JSON.stringify({ pid: process.pid, identity: 'old-process-instance' })]) {
      await writeFile(path, owner);
      const release = acquireRuntimeUpdateLock(runtime, 'first');
      try { expect(() => acquireRuntimeUpdateLock(runtime, 'second')).toThrow('already in progress'); }
      finally { release(); }
    }
  });

});
