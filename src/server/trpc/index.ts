import { createKeyServices } from './keyServices.js';
import { oauthServices } from './oauthServices.js';
import { accountServices } from './accountServices.js';
import { TRPCError } from '@trpc/server';
import { createAdminDataServices } from './dataServices.js';
import { registerUsageDownload } from './usageDownload.js';
import { fastifyTRPCPlugin, type CreateFastifyContextOptions } from '@trpc/server/adapters/fastify';
import type { FastifyInstance } from 'fastify';
import { config } from '../config.js';
import { getRequestClientIp, isIpAllowed } from '../middleware/clientIp.js';
import { saveAdminCheckinSchedule, triggerAdminCheckin } from '../services/checkinAdminService.js';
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

export async function registerAdminRpc(app: FastifyInstance) {
  const download = registerUsageDownload(app);
  const shutdown = new AbortController();
  // onClose 要等活动响应结束。仅销毁本实例的长连接，由 tRPC 的请求信号退订。
  // 进程内的任务注册表还服务于其他实例和已经提交操作的等待者。
  app.addHook('preClose', async () => {
    shutdown.abort();
  });

  function createContext({ req, res, info }: CreateFastifyContextOptions): AdminContext {
    const clientIp = getRequestClientIp(req);
    const preventCaching = () => { res.header('Cache-Control', 'no-store'); };
    if (info.calls.some(call => /^(routes|accountTokens|downstreamKeys)\./.test(call.path))) preventCaching();
    const retryAfter = (seconds: number) => { res.header('retry-after', String(seconds)); };
    const canObserveTasks = () => !shutdown.signal.aborted && !res.raw.destroyed
      && extractBearerToken(req.headers.authorization) === config.authToken
      && isIpAllowed(getRequestClientIp(req), config.adminIpAllowlist);
    if ((info.type === 'subscription' || info.calls.some(call => call.path === 'usage.export')) && canObserveTasks()) {
      const close = () => res.raw.destroy();
      // 首次鉴权和限频由管理端 hook 负责。空闲期间只复核内存里的授权，绝不读任务。
      const timer = setInterval(() => { if (!canObserveTasks()) close(); }, 15_000).unref();
      shutdown.signal.addEventListener('abort', close, { once: true });
      res.raw.once('close', () => {
        clearInterval(timer);
        shutdown.signal.removeEventListener('abort', close);
      });
    }
    const data = createAdminDataServices(req, res, clientIp, download(res, canObserveTasks));
    return {
      ...createKeyServices({ preventCaching, canReadSecret: canObserveTasks }),
      requestId: req.id, clientIp, retryAfter, routes: routeHandlers, sites: siteServices, data,
      checkin: { trigger: triggerAdminCheckin, saveSchedule: saveAdminCheckinSchedule },
      accounts: accountServices, oauth: oauthServices(req, clientIp, res),
      readRouteDefaults, canObserveTasks, subscribeToBackgroundTask: (...args) => subscribeToBackgroundTask(...args),
    };
  }

  await app.register(fastifyTRPCPlugin<AppRouter>, {
    prefix: '/api/trpc',
    trpcOptions: { router: appRouter, createContext, allowBatching: false },
  });
}
