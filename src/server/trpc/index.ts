import { fastifyTRPCPlugin, type CreateFastifyContextOptions } from '@trpc/server/adapters/fastify';
import type { FastifyInstance } from 'fastify';
import { getRequestClientIp } from '../middleware/clientIp.js';
import { readRouteDefaults } from '../services/routeRoutingPreset.js';
import { appRouter, type AppRouter } from './router.js';
import type { AdminContext } from './trpc.js';

function createContext({ req }: CreateFastifyContextOptions): AdminContext {
  return { requestId: req.id, clientIp: getRequestClientIp(req), readRouteDefaults };
}

export async function registerAdminRpc(app: FastifyInstance) {
  await app.register(fastifyTRPCPlugin<AppRouter>, {
    prefix: '/api/trpc',
    trpcOptions: { router: appRouter, createContext, allowBatching: false },
  });
}
