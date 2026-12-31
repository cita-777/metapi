import './isolatedDb.js';
import type { FastifyInstance } from 'fastify';
import { isPublicApiRoute } from '../desktop.js';
import { createAdminAuthHook } from '../middleware/apiPath.js';
import { authMiddleware } from '../middleware/auth.js';
import { adminHttpRoutes } from '../routes/api/adminHttp.js';
import { registerAdminRpc } from '../trpc/index.js';

export async function registerAuthenticatedAdmin(server: FastifyInstance) {
  server.addHook('onRequest', createAdminAuthHook(authMiddleware, isPublicApiRoute));
  await server.register(adminHttpRoutes);
  await server.register(registerAdminRpc);
}
