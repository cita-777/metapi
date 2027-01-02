import type { ChildProcess } from 'node:child_process';
import { setTimeout as delay } from 'node:timers/promises';

type DesktopServerEnvInput = {
  inheritedEnv?: NodeJS.ProcessEnv;
  userDataDir: string;
  logsDir: string;
  port: number;
  appVersion: string;
};

type WaitForServerReadyInput = {
  url: string;
  child?: ChildProcess;
  timeoutMs?: number;
  intervalMs?: number;
};

type ServerExitState = {
  code: number | null;
  signal: NodeJS.Signals | null;
};

type DesktopServerWorkingDirInput = {
  appPath: string;
  resourcesPath: string;
  isPackaged: boolean;
};

const DEFAULT_DESKTOP_SERVER_PORT = 4000;

export function buildDesktopServerEnv(input: DesktopServerEnvInput): NodeJS.ProcessEnv {
  const host = (input.inheritedEnv?.HOST || '0.0.0.0').trim() || '0.0.0.0';

  return {
    ...(input.inheritedEnv || {}),
    HOST: host,
    PORT: String(input.port),
    DATA_DIR: input.userDataDir,
    METAPI_DESKTOP: '1',
    METAPI_LOG_DIR: input.logsDir,
    METAPI_RELEASE_VERSION: input.appVersion,
  };
}

export function createDesktopServerUrl(port: number): string {
  return `http://127.0.0.1:${port}`;
}

export function createDesktopHealthUrl(port: number): string {
  return `${createDesktopServerUrl(port)}/api/desktop/health`;
}

export function resolveDesktopServerPort(env?: NodeJS.ProcessEnv): number {
  const forcedPort = Number.parseInt(env?.METAPI_DESKTOP_SERVER_PORT || '', 10);
  if (Number.isFinite(forcedPort) && forcedPort > 0) return forcedPort;
  return DEFAULT_DESKTOP_SERVER_PORT;
}

export function resolveDesktopServerWorkingDir(input: DesktopServerWorkingDirInput): string {
  return input.isPackaged ? input.resourcesPath : input.appPath;
}

export async function waitForServerReady({
  url, child, timeoutMs = 45_000, intervalMs = 250,
}: WaitForServerReadyInput): Promise<void> {
  const controller = new AbortController();
  const { signal } = controller;
  const fail = (error: Error) => controller.abort(error);
  const onExit = (code: number | null, reason: NodeJS.Signals | null) => {
    fail(new Error(`Metapi desktop server exited during startup (${reason ?? code})`));
  };
  child?.once('error', fail);
  child?.once('exit', onExit);
  const timer = setTimeout(() => fail(new Error('Timed out waiting for metapi desktop server')), timeoutMs);
  try {
    for (;;) {
      try {
        const response = await fetch(url, { signal, redirect: 'error' });
        if (response.ok) {
          if ((await response.json())?.ok === true && !signal.aborted) return;
        } else {
          await response.body?.cancel();
        }
      } catch {
        // 后端启动时可能还没有监听，或尚未返回完整的健康检查结果。
      }
      await delay(intervalMs, undefined, { signal });
    }
  } catch (error) {
    throw signal.reason ?? error;
  } finally {
    clearTimeout(timer);
    child?.off('error', fail);
    child?.off('exit', onExit);
  }
}

export function isFatalServerExit(exitState: ServerExitState): boolean {
  return exitState.code !== null && exitState.code !== 0 && !exitState.signal;
}
