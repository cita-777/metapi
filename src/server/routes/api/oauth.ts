import type { FastifyInstance } from 'fastify';
import { createRateLimitGuard } from '../../middleware/requestRateLimit.js';
import { renderOauthCallbackPage } from '../../services/oauth/callbackPage.js';
import { handleOauthCallback, isOauthIdentityError } from '../../services/oauth/service.js';

const limitOauthCallback = createRateLimitGuard({ bucket: 'oauth-callback', max: 30, windowMs: 60_000 });

// 提供方协议的回调页不展示连接编号、恢复信息和上游诊断。
export async function oauthRoutes(app: FastifyInstance) {
  app.get<{ Params: { provider: string }; Querystring: { state?: string; code?: string; error?: string } }>(
    '/api/oauth/callback/:provider',
    { preHandler: [limitOauthCallback] },
    async (request, reply) => {
      let succeeded = true;
      try {
        await handleOauthCallback({
          provider: request.params.provider,
          state: String(request.query.state || ''),
          code: request.query.code,
          error: request.query.error,
        });
      } catch (error) {
        if (isOauthIdentityError(error) && error.statusCode === 409) reply.code(409);
        succeeded = false;
      }

      reply.type('text/html; charset=utf-8');
      return renderOauthCallbackPage(succeeded, request.headers['accept-language']);
    },
  );
}
