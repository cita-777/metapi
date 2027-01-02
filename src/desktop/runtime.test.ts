import { ChildProcess } from 'node:child_process';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  buildDesktopServerEnv,
  createDesktopServerUrl,
  isFatalServerExit,
  resolveDesktopServerPort,
  resolveDesktopServerWorkingDir,
  waitForServerReady,
} from './runtime.js';

describe('desktop runtime helpers', () => {
  it('builds desktop server env with external listen host and app directories', () => {
    const env = buildDesktopServerEnv({
      inheritedEnv: {
        AUTH_TOKEN: 'admin-token',
        PROXY_TOKEN: 'proxy-token',
        METAPI_RELEASE_VERSION: '0.0.0',
      },
      userDataDir: '/tmp/metapi-data',
      logsDir: '/tmp/metapi-logs',
      port: 4312,
      appVersion: '1.4.0',
    });

    expect(env.HOST).toBe('0.0.0.0');
    expect(env.PORT).toBe('4312');
    expect(env.DATA_DIR).toBe('/tmp/metapi-data');
    expect(env.METAPI_LOG_DIR).toBe('/tmp/metapi-logs');
    expect(env.AUTH_TOKEN).toBe('admin-token');
    expect(env.PROXY_TOKEN).toBe('proxy-token');
    expect(env.METAPI_RELEASE_VERSION).toBe('1.4.0');
  });

  it('creates the browser URL from the local desktop port', () => {
    expect(createDesktopServerUrl(4312)).toBe('http://127.0.0.1:4312');
  });

  it('defaults desktop backend port to 4000', () => {
    expect(resolveDesktopServerPort({})).toBe(4000);
  });

  it('honors explicit desktop backend port override', () => {
    expect(resolveDesktopServerPort({
      METAPI_DESKTOP_SERVER_PORT: '4312',
    })).toBe(4312);
  });

  it('uses resources path as backend cwd for packaged desktop builds', () => {
    expect(resolveDesktopServerWorkingDir({
      appPath: 'C:/Users/test/AppData/Local/Programs/Metapi/resources/app.asar',
      resourcesPath: 'C:/Users/test/AppData/Local/Programs/Metapi/resources',
      isPackaged: true,
    })).toBe('C:/Users/test/AppData/Local/Programs/Metapi/resources');

    expect(resolveDesktopServerWorkingDir({
      appPath: '/workspace/metapi',
      resourcesPath: '/tmp/electron/resources',
      isPackaged: false,
    })).toBe('/workspace/metapi');
  });

  describe('后端启动', () => {
    const url = 'http://127.0.0.1:4312/api/desktop/health';

    afterEach(() => {
      vi.unstubAllGlobals();
      vi.useRealTimers();
    });

    it('只接受成功且明确就绪的健康检查', async () => {
      const fetcher = vi.fn()
        .mockRejectedValueOnce(new Error('offline'))
        .mockResolvedValueOnce(Response.json({ ok: true }, { status: 503 }))
        .mockResolvedValueOnce(new Response('<html>'))
        .mockResolvedValueOnce(Response.json({ ok: false }))
        .mockResolvedValueOnce(Response.json({ ok: 'true' }))
        .mockResolvedValueOnce(Response.json({ ok: true }));
      vi.stubGlobal('fetch', fetcher);
      await waitForServerReady({ url, intervalMs: 0 });
      expect(fetcher).toHaveBeenCalledTimes(6);
    });

    it('请求无响应也会在总时限到达时取消', async () => {
      vi.useFakeTimers();
      const fetcher = vi.fn((_url: string, { signal }: RequestInit) => new Promise((_resolve, reject) => {
        signal?.addEventListener('abort', () => reject(signal.reason), { once: true });
      }));
      vi.stubGlobal('fetch', fetcher);
      const ready = expect(waitForServerReady({ url, timeoutMs: 50 })).rejects.toThrow('Timed out');
      await vi.advanceTimersByTimeAsync(50);
      expect(fetcher.mock.calls[0][1].signal?.aborted).toBe(true);
      await ready;
    });

    it('在轮询间隔内超时也会马上结束', async () => {
      vi.useFakeTimers();
      vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('offline')));
      const ready = expect(waitForServerReady({ url, timeoutMs: 50, intervalMs: 500 })).rejects.toThrow('Timed out');
      await vi.advanceTimersByTimeAsync(50);
      await ready;
    });

    it.each(['error', 'exit'])('托管进程在启动时发生 %s 会结束正在等待的检查', async (event) => {
      vi.useFakeTimers();
      vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('offline')));
      const child = new ChildProcess();
      const ready = waitForServerReady({ url, child });
      if (event === 'error') child.emit('error', new Error('spawn failed'));
      else child.emit('exit', 1, null);
      await expect(ready).rejects.toThrow(event === 'error' ? 'spawn failed' : 'exited');
      expect(vi.getTimerCount()).toBe(0);
    });
  });

  it('treats non-zero non-signal exits as fatal', () => {
    expect(isFatalServerExit({ code: 1, signal: null })).toBe(true);
    expect(isFatalServerExit({ code: 0, signal: null })).toBe(false);
    expect(isFatalServerExit({ code: null, signal: 'SIGTERM' })).toBe(false);
  });
});
