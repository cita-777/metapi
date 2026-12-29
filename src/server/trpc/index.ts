import { routeHandlers } from './routeHandlers.js';
import { fastifyTRPCPlugin, type CreateFastifyContextOptions } from '@trpc/server/adapters/fastify';
import type { FastifyInstance } from 'fastify';
import { config } from '../config.js';
import { getRequestClientIp, isIpAllowed } from '../middleware/clientIp.js';
import { subscribeToBackgroundTask } from '../services/backgroundTaskService.js';
import { readRouteDefaults } from '../services/routeRoutingPreset.js';
import { extractBearerToken } from '../shared/headers.js';
import { appRouter, type AppRouter } from './router.js';
import type { AdminContext } from './trpc.js';

export async function registerAdminRpc(app: FastifyInstance) {
  const shutdown = new AbortController();
  // onClose 要等活动响应结束。仅销毁本实例的长连接，由 tRPC 的请求信号退订。
  // 进程内的任务注册表还服务于其他实例和已经提交操作的等待者。
  app.addHook('preClose', async () => {
    shutdown.abort();
  });

  function createContext({ req, res, info }: CreateFastifyContextOptions): AdminContext {
    const clientIp = getRequestClientIp(req);
    if (info.calls.some(call => call.path.startsWith('routes.'))) res.header('Cache-Control', 'no-store');
    const retryAfter = (seconds: number) => { res.header('retry-after', String(seconds)); };
    const canObserveTasks = () => !shutdown.signal.aborted && !res.raw.destroyed
      && extractBearerToken(req.headers.authorization) === config.authToken
      && isIpAllowed(getRequestClientIp(req), config.adminIpAllowlist);
    if (info.type === 'subscription' && canObserveTasks()) {
      const close = () => res.raw.destroy();
      // 首次鉴权和限频由管理端 hook 负责。空闲期间只复核内存里的授权，绝不读任务。
      const timer = setInterval(() => { if (!canObserveTasks()) close(); }, 15_000).unref();
      shutdown.signal.addEventListener('abort', close, { once: true });
      res.raw.once('close', () => {
        clearInterval(timer);
        shutdown.signal.removeEventListener('abort', close);
      });
    }
    return { requestId: req.id, clientIp, retryAfter, routes: routeHandlers, readRouteDefaults, canObserveTasks, subscribeToBackgroundTask };
  }

  await app.register(fastifyTRPCPlugin<AppRouter>, {
    prefix: '/api/trpc',
    trpcOptions: { router: appRouter, createContext, allowBatching: false },
  });
}
