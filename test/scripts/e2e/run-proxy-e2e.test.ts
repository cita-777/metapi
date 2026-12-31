import { spawnSync } from 'node:child_process';
import { EventEmitter, once } from 'node:events';
import { createServer } from 'node:net';
import { resolve } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { selectLoopbackEndpoint } from '../../../scripts/dev/loopback-endpoint.mjs';
import { stopChild } from './metapi-server.mjs';
import { parseOptions } from './run-proxy-e2e.mjs';

describe('proxy E2E orchestration', () => {
  it('uses the same default report locally and accepts a separate case file', () => {
    expect(parseOptions([]).report).toBe(resolve('tmp/e2e-proxy/report.json'));
    expect(parseOptions(['--report', 'out.json', '--cases', 'other.json'])).toEqual({
      report: resolve('out.json'), cases: resolve('other.json'),
    });
    expect(() => parseOptions(['--base', 'elsewhere'])).toThrow();
    expect(() => parseOptions(['--report'])).toThrow();
  });

  it('返回的回环端口可以立即重新监听', async () => {
    const { host, port, base } = await selectLoopbackEndpoint();
    expect(host).toBe('127.0.0.1');
    expect(port).toBeGreaterThan(0);
    expect(base).toBe(`http://127.0.0.1:${port}`);
    await using server = createServer();
    server.listen(port, host);
    await once(server, 'listening');
  });

  it('never signals a child that already exited', async () => {
    const kill = vi.fn();
    await stopChild({ pid: 123, exitCode: 1, signalCode: null, kill });
    await stopChild({ pid: 123, exitCode: null, signalCode: 'SIGTERM', kill });
    expect(kill).not.toHaveBeenCalled();
  });

  it.each([false, true])('waits for exit and only escalates when needed (stuck: %s)', async (stuck) => {
    vi.useFakeTimers();
    try {
      const child = Object.assign(new EventEmitter(), {
        pid: 123, exitCode: null, signalCode: null, kill: vi.fn(),
      });
      const stopped = stopChild(child);
      expect(child.kill).toHaveBeenCalledWith('SIGTERM');
      if (stuck) await vi.advanceTimersByTimeAsync(3_000);
      child.emit('exit');
      await stopped;
      await vi.runAllTimersAsync();
      expect(child.kill.mock.calls.flat()).toEqual(stuck ? ['SIGTERM', 'SIGKILL'] : ['SIGTERM']);
    } finally {
      vi.useRealTimers();
    }
  });

  it('rejects non-loopback service connections before DNS lookup', () => {
    const result = spawnSync(process.execPath, ['--import', './test/scripts/e2e/loopback-only.mjs',
      '-e', "require('node:net').connect(443, 'upstream.invalid')"], { encoding: 'utf8' });
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('only accepts loopback connections');
  });
});
