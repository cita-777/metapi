import { createKeyServices } from './keyServices.js';
import { oauthServices } from './oauthServices.js';
import { accountServices } from './accountServices.js';
import { TRPCError } from '@trpc/server';
import { createAdminDataServices } from './dataServices.js';
import { registerUsageDownload } from './usageDownload.js';
import { PlaygroundJobManager } from '../services/playgroundJobService.js';
import { operationServices, playgroundServices } from './operationServices.js';
import { adminSessionSignal } from '../services/adminCredentialService.js';
import { fastifyTRPCPlugin, type CreateFastifyContextOptions } from '@trpc/server/adapters/fastify';
import type { FastifyInstance } from 'fastify';
import { config } from '../config.js';
import { getRequestClientIp, isIpAllowed } from '../middleware/auth.js';
import { allowBufferedJsonCompression } from '../middleware/responseCompression.js';
import { triggerAdminCheckin } from '../services/checkinAdminService.js';
import { subscribeToBackgroundTask } from '../services/backgroundTaskService.js';
import { readSiteModels } from '../services/adminSiteService.js';
import { batchUpdateSiteConfigurations, deleteSiteConfiguration, replaceSiteDisabledModels } from '../services/siteConfigurationService.js';
import { sharedOAuthSiteMessage } from '../services/siteWriteScope.js';
import { readRouteDefaults } from '../services/routeRoutingPreset.js';
import { extractBearerToken } from '../shared/headers.js';
import { routeHandlers } from './routeHandlers.js';
import { appRouter, type AppRouter } from './router.js';
import type { AdminContext } from './trpc.js';

export const siteServices: AdminContext['sites'] = {
  async remove(id) {
    const result = await deleteSiteConfiguration(id, true);
    if (result.write === 'failed') {
      if (result.reason === '站点不存在') throw new TRPCError({ code: 'NOT_FOUND' });
      throw new TRPCError({ code: result.reason === sharedOAuthSiteMessage ? 'CONFLICT' : 'INTERNAL_SERVER_ERROR' });
    }
    return result;
  },
  batch: (ids, action) => batchUpdateSiteConfigurations(ids, action, true),
  readModels: readSiteModels,
  replaceDisabledModels: replaceSiteDisabledModels,
};

// 这些读取使用 POST 以免搜索词等输入进入 URL。其他 mutation 可能返回密钥、备份或下载。
const postReads = new Set([
  'usage.page', 'usage.summary', 'messages.events', 'messages.announcements', 'search',
  'routes.matchModels', 'routes.preview', 'routes.modelDecisions', 'routes.scopedDecisions', 'routes.decisions',
]);

export async function registerAdminRpc(app: FastifyInstance) {
  const download = registerUsageDownload(app);
  const shutdown = new AbortController();
  const jobs = new PlaygroundJobManager();
  const playground = playgroundServices(jobs, shutdown.signal);
  // onClose 要等活动响应结束。仅销毁本实例的长连接，由 tRPC 的请求信号退订。
  // 进程内的任务注册表还服务于其他实例和已经提交操作的等待者。
  app.addHook('preClose', async () => {
    shutdown.abort();
    jobs.dispose();
  });

  function createContext({ req, res, info }: CreateFastifyContextOptions): AdminContext {
    // 测试台前台流的输入只能放在 POST 正文里。不要将方法覆盖扩展到查询或只读订阅。
    const path = info.calls[0]?.path;
    const stream = path === 'playground.stream';
    if ((stream && req.method !== 'POST')
      || (!stream && req.method === 'POST' && (info.type === 'query' || info.type === 'subscription'))) {
      throw new TRPCError({ code: 'METHOD_NOT_SUPPORTED' });
    }
    const clientIp = getRequestClientIp(req);
    if (!info.isBatchCall && (info.type === 'query' || (info.type === 'mutation' && postReads.has(path)))) {
      allowBufferedJsonCompression(res);
    }
    const preventCaching = () => { res.header('Cache-Control', 'no-store'); };
    const retryAfter = (seconds: number) => { res.header('retry-after', String(seconds)); };
    const session = adminSessionSignal();
    if (info.type !== 'subscription') preventCaching();
    const canObserveTasks = () => !shutdown.signal.aborted && !session.aborted && !res.raw.destroyed
      && extractBearerToken(req.headers.authorization) === config.authToken
      && isIpAllowed(getRequestClientIp(req), config.adminIpAllowlist);
    if ((info.type === 'subscription' || info.calls.some(call => call.path === 'usage.export')) && canObserveTasks()) {
      const close = () => res.raw.destroy();
      // 首次鉴权和限频由管理端 hook 负责。空闲期间只复核内存里的授权，绝不读任务。
      const timer = setInterval(() => { if (!canObserveTasks()) close(); }, 15_000).unref();
      session.addEventListener('abort', close, { once: true });
      shutdown.signal.addEventListener('abort', close, { once: true });
      res.raw.once('close', () => {
        clearInterval(timer);
        session.removeEventListener('abort', close);
        shutdown.signal.removeEventListener('abort', close);
      });
    }
    const data = createAdminDataServices(req, res, clientIp, download(res, canObserveTasks));
    return {
      ...createKeyServices({ preventCaching, canReadSecret: canObserveTasks }),
      requestId: req.id, clientIp, retryAfter,
      playground, operations: operationServices(clientIp, res),
      routes: routeHandlers, sites: siteServices, data,
      checkin: { trigger: triggerAdminCheckin },
      accounts: accountServices, oauth: oauthServices(req, clientIp, res),
      readRouteDefaults, canObserveTasks, subscribeToBackgroundTask: (...args) => subscribeToBackgroundTask(...args),
    };
  }

  await app.register(fastifyTRPCPlugin<AppRouter>, {
    prefix: '/api/trpc',
    trpcOptions: { router: appRouter, createContext, allowBatching: false, allowMethodOverride: true },
  });
}
