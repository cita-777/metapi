// 黑盒 E2E 共用的 metapi 服务端生命周期：随机回环端口、一次性数据目录、等待就绪和退出清理。
// e2e:proxy 和 e2e:live 都从这里启动服务，不各自维护一份。
import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { access, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from 'node:net';
import { setTimeout as delay } from 'node:timers/promises';

export const HOST = '127.0.0.1';
export const SERVER_ENTRY = 'dist/server/index.js';
const LOOPBACK_PRELOADS = [
  '--import', './test/scripts/e2e/loopback-only.mjs',
  '--import', './test/scripts/e2e/assert-admin-routes.mjs',
];

async function ephemeralPort({ host }) {
  const socket = createServer();
  socket.listen(0, host);
  await once(socket, 'listening');
  const { port } = socket.address();
  socket.close();
  await once(socket, 'close');
  return port;
}

export async function selectEndpoint(findPort = ephemeralPort) {
  const port = await findPort({ host: HOST });
  return { port, base: `http://${HOST}:${port}` };
}

export async function stopChild(child) {
  if (!child?.pid || child.exitCode !== null || child.signalCode !== null) return;
  const exited = once(child, 'exit');
  child.kill('SIGTERM');
  const timer = setTimeout(() => child.kill('SIGKILL'), 3_000);
  try {
    await exited;
  } finally {
    clearTimeout(timer);
  }
}

export async function waitForHealth(base, signal, timeoutMs = 60_000) {
  const deadline = AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)]);
  while (!deadline.aborted) {
    try {
      const response = await fetch(`${base}/healthz`, {
        redirect: 'error',
        signal: AbortSignal.any([deadline, AbortSignal.timeout(2_000)]),
      });
      if (response.ok && (await response.json()).ready === true) return;
    } catch {
      // 数据库初始化期间端口可能还没打开。
    }
    await delay(200);
  }
  signal.throwIfAborted();
  throw new Error(`server did not become ready within ${Math.round(timeoutMs / 1000)}s`);
}

/** 构建产物缺失时提示先构建，不在 E2E 里隐式构建。 */
export async function assertBuilt(paths, hint) {
  await Promise.all(paths.map((path) => access(path))).catch(() => {
    throw new Error(`run ${hint} first`);
  });
}

/**
 * 为一次 E2E 运行准备中断信号和清理栈：Ctrl+C 或 SIGTERM 时中止，结束时逆序释放全部资源。
 * @template T
 * @param {(context: { controller: AbortController, signal: AbortSignal, resources: AsyncDisposableStack }) => Promise<T>} body
 * @returns {Promise<T>}
 */
export async function withE2eRun(body) {
  const controller = new AbortController();
  const interrupt = () => controller.abort(new Error('E2E interrupted'));
  const resources = new AsyncDisposableStack();
  process.on('SIGINT', interrupt);
  process.on('SIGTERM', interrupt);
  resources.defer(() => {
    process.off('SIGINT', interrupt);
    process.off('SIGTERM', interrupt);
  });
  try {
    return await body({ controller, signal: controller.signal, resources });
  } finally {
    await resources.disposeAsync();
  }
}

/**
 * 启动 dist 中的 metapi。所有清理都登记到 resources，调用方 disposeAsync 时按逆序执行。
 * loopbackOnly 为 true 时预加载回环限制，服务端无法连接外部地址；e2e:live 需要访问真实上游时关闭。
 * live 运行丢弃子进程输出，避免服务端错误带出请求信息。
 */
export async function startMetapiServer({
  resources,
  controller,
  loopbackOnly = true,
  quiet = false,
  dataDirPrefix = 'metapi-e2e-',
}) {
  const { signal } = controller;
  const dataDir = await mkdtemp(join(tmpdir(), dataDirPrefix));
  resources.defer(() => rm(dataDir, { recursive: true, force: true }));
  const { port, base } = await selectEndpoint();
  const tokens = { AUTH_TOKEN: randomUUID(), PROXY_TOKEN: randomUUID() };
  const args = [...(loopbackOnly ? LOOPBACK_PRELOADS : []), SERVER_ENTRY];
  // 不继承调用方的环境变量：服务端只拿到本次运行的随机令牌和一次性数据目录。
  const server = spawn(process.execPath, args, {
    stdio: ['ignore', 'ignore', quiet ? 'ignore' : 'inherit'],
    env: {
      ...tokens, HOST, PORT: String(port), DB_TYPE: 'sqlite', DATA_DIR: dataDir,
      DOTENV_CONFIG_PATH: join(dataDir, '.env'), UPDATE_CENTER_RUNTIME_DIR: join(dataDir, 'runtime'),
    },
  });
  resources.defer(() => stopChild(server));
  server.once('error', (error) => controller.abort(error));
  server.once('exit', (code) => controller.abort(new Error(`server exited (${code})`)));
  await waitForHealth(base, signal);
  return { base, port, tokens, dataDir };
}
