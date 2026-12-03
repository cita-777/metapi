import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readdir, readFile, writeFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { describe, expect, it, vi } from 'vitest';
import { patchRuntimeStateAsync, readRuntimeJsonAsync, withRuntimeFileLockAsync, acquireRuntimeUpdateLockAsync } from './runtime-state-async.mjs';
import { acquireRuntimeUpdateLock } from './runtime-state.mjs';

describe('asynchronous server lock and synchronous Runner interoperability', () => {
  it('keeps the event loop and snapshot reads available while waiting for a real Runner lock', async () => {
    const runtime = await mkdtemp(join(tmpdir(), 'runtime-async-'));
    await writeFile(join(runtime, 'state.json'), JSON.stringify({ count: 1 }));
    const child = spawn(process.execPath, ['--input-type=module', '-e', `
      import { existsSync } from 'node:fs'; import { join } from 'node:path';
      const [moduleUrl, runtime] = process.argv.slice(1);
      const { withRuntimeFileLock, readRuntimeJson, writeJsonAtomic } = await import(moduleUrl);
      withRuntimeFileLock(runtime, 'state', () => {
        process.send('locked'); const deadline = Date.now() + 10000;
        while (!existsSync(join(runtime, 'release'))) {
          if (Date.now() > deadline) throw new Error('test barrier timed out');
          Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
        }
        const path = join(runtime, 'state.json');
        writeJsonAtomic(path, { ...readRuntimeJson(path), count: 2 });
      }); process.disconnect();`, new URL('./runtime-state.mjs', import.meta.url).href, runtime], { stdio: ['ignore', 'ignore', 'pipe', 'ipc'] });
    const exited = once(child, 'exit');
    let update: Promise<unknown> | undefined;
    try {
      await once(child, 'message');
      let finished = false;
      update = patchRuntimeStateAsync(runtime, { taskId: 'server' }).then((value) => { finished = true; return value; });
      await vi.waitFor(async () => expect((await readdir(join(runtime, '.locks-state'))).filter((entry) => entry.endsWith('.json'))).toHaveLength(2), { timeout: 5000 });
      expect(finished).toBe(false);
      const observed = await readRuntimeJsonAsync(join(runtime, 'state.json'));
      expect(observed).toEqual({ count: 1 });
      await new Promise((resolve) => setTimeout(resolve, 5));
      expect(finished).toBe(false);
      await writeFile(join(runtime, 'release'), 'go');
      expect((await exited)[0]).toBe(0);
      await expect(update).resolves.toMatchObject({ count: 2, taskId: 'server' });
      expect(JSON.parse(await readFile(join(runtime, 'state.json'), 'utf8'))).toMatchObject({ count: 2, taskId: 'server' });
    } finally { child.kill('SIGKILL'); await update?.catch(() => undefined); await rm(runtime, { recursive: true, force: true }); }
  }, 15000);

  it('holds the async lock until an awaited callback is complete', async () => {
    const runtime = await mkdtemp(join(tmpdir(), 'runtime-async-'));
    let release!: () => void; let entered!: () => void;
    const ready = new Promise<void>((resolve) => { entered = resolve; });
    const gate = new Promise<void>((resolve) => { release = resolve; });
    const order: string[] = [];
    try {
      const first = withRuntimeFileLockAsync(runtime, 'state', async () => { entered(); await gate; order.push('first'); });
      await ready;
      const second = withRuntimeFileLockAsync(runtime, 'state', async () => { order.push('second'); });
      await vi.waitFor(async () => expect((await readdir(join(runtime, '.locks-state'))).filter((entry) => entry.endsWith('.json'))).toHaveLength(2));
      expect(order).toEqual([]); release(); await Promise.all([first, second]);
      expect(order).toEqual(['first', 'second']);
    } finally { release(); await rm(runtime, { recursive: true, force: true }); }
  });

  it('shares update ownership with the sync API and observes corrupt snapshots without modifying files', async () => {
    const runtime = await mkdtemp(join(tmpdir(), 'runtime-observe-'));
    try {
      const release = acquireRuntimeUpdateLock(runtime, 'runner');
      await expect(acquireRuntimeUpdateLockAsync(runtime, 'server')).rejects.toMatchObject({ code: 'UPDATE_IN_PROGRESS' });
      release();
      const releaseAsync = await acquireRuntimeUpdateLockAsync(runtime, 'server');
      expect(() => acquireRuntimeUpdateLock(runtime, 'runner')).toThrow('already in progress');
      await releaseAsync();
      await writeFile(join(runtime, 'pending.json'), '{corrupt');
      const entries = await readdir(runtime);
      expect(await readRuntimeJsonAsync(join(runtime, 'pending.json'))).toBeNull();
      expect(await readdir(runtime)).toEqual(entries);
      expect(await readFile(join(runtime, 'pending.json'), 'utf8')).toBe('{corrupt');
    } finally { await rm(runtime, { recursive: true, force: true }); }
  });
});
