import type { FastifyRequest, FastifyReply } from 'fastify';
import { TRPCError } from '@trpc/server';
import { limitOauth } from '../middleware/oauthLimits.js';
import { publicQuotaFailure } from '../services/oauth/quota.js';
import { subscribeOauthSession } from '../services/oauth/sessionStore.js';
import * as oauth from '../services/oauth/service.js';
import { createOauthRouteUnit, deleteOauthRouteUnit, updateOauthRouteUnit } from '../services/oauth/routeUnitCommands.js';
import { parseSiteProxyUrlInput } from '../services/siteProxy.js';
import type { OAuthServices } from './oauth.js';
import { AdminDiagnostic } from './trpc.js';

export function oauthServices(request: FastifyRequest, clientIp: string, reply: FastifyReply): OAuthServices {
  function check(name: Exclude<keyof OAuthServices, 'read'>) {
    const retryAfter = limitOauth(name, clientIp);
    if (!retryAfter) return;
    reply.header('Retry-After', retryAfter);
    throw new TRPCError({ code: 'TOO_MANY_REQUESTS', cause: new AdminDiagnostic('请求过于频繁，请稍后再试') });
  }
  async function run<T>(name: Exclude<keyof OAuthServices, 'read'>, action: () => Promise<T>) {
    check(name);
    try {
      return await action();
    } catch (error) {
      if (oauth.isOauthIdentityError(error)) {
        throw new TRPCError({ code: error.statusCode === 403 ? 'FORBIDDEN' : error.statusCode === 404 ? 'NOT_FOUND'
          : error.statusCode === 409 ? 'CONFLICT' : error.statusCode === 422 ? 'UNPROCESSABLE_CONTENT' : 'BAD_REQUEST' });
      }
      if (name === 'import' && error instanceof Error) {
        throw new TRPCError({ code: error instanceof oauth.OauthImportValidationError ? 'BAD_REQUEST' : 'INTERNAL_SERVER_ERROR',
          cause: new AdminDiagnostic(oauth.publicOauthImportFailure(error.message)) });
      }
      if (error instanceof Error && ['没有找到这个 OAuth 路由单元，请刷新页面', '没有找到这个 OAuth 连接，请刷新页面', '路由单元包含不存在的连接'].includes(error.message)) {
        throw new TRPCError({ code: 'NOT_FOUND', cause: new AdminDiagnostic(error.message) });
      }
      if (error instanceof Error && ['路由单元至少需要选择 2 个连接', '请填写路由单元名称', '路由单元调度策略无效',
        '所选连接已属于其他路由单元', '路由单元仅支持 OAuth 连接', '路由单元中的连接必须属于同一站点',
        '路由单元中的连接必须属于同一 OAuth 提供方', '该连接不是 OAuth 管理账号'].includes(error.message)) {
        throw new TRPCError({ code: 'BAD_REQUEST', cause: new AdminDiagnostic(error.message) });
      }
      throw error;
    }
  }
  function adminToken() {
    if (!request.headers.authorization) throw new TRPCError({ code: 'UNAUTHORIZED' });
    return request.headers.authorization;
  }
  return {
    prepareIdentity: input => run('prepareIdentity', () => oauth.startOauthSession({
      ...input, requestOrigin: request.protocol + '://' + request.host,
      identityChange: { ...input.identityChange, adminToken: adminToken() },
    })),
    confirmIdentity: input => run('confirmIdentity', async () => {
      const saved = await oauth.confirmOauthIdentityChange(input.sessionId, adminToken());
      if (!saved.resourceId || !saved.revision) throw new TRPCError({ code: 'CONFLICT' });
      return { committed: true as const, resourceId: saved.resourceId, revision: saved.revision };
    }),
    updateProxy: input => run('updateProxy', async () => {
      if (!parseSiteProxyUrlInput(input.proxyUrl).valid) throw new TRPCError({ code: 'BAD_REQUEST' });
      const result = await oauth.updateOauthConnectionProxySettings(input);
      return { accountId: input.accountId, hasProxy: !!result.proxyUrl, useSystemProxy: result.useSystemProxy, modelRefresh: { status: result.modelRefresh.status } };
    }),
    refreshQuota: input => run('refreshQuota', async () => {
      const result = await oauth.refreshOauthConnectionQuotaBatch(input.accountIds);
      return { ...result, items: result.items.map(({ accountId, success, quota, error }) => ({
        accountId, success, quota: quota && oauth.projectOauthQuota(quota),
        ...(!success && { error: publicQuotaFailure(error) }),
      })) };
    }),
    import: input => run('import', async () => {
      if (!parseSiteProxyUrlInput(input.proxyUrl).valid) throw new TRPCError({ code: 'BAD_REQUEST' });
      const result = await oauth.importOauthConnectionsFromNativeJson(input);
      return { ...result, items: result.items.map(({ accountId, provider, status, message }, index) => ({
        name: '#' + (index + 1), accountId, provider, status, ...(status === 'failed' && { message: oauth.publicOauthImportFailure(message) }),
      })) };
    }),
    createUnit: input => run('createUnit', () => createOauthRouteUnit(input)),
    updateUnit: input => run('updateUnit', () => updateOauthRouteUnit(input)),
    deleteUnit: input => run('deleteUnit', () => deleteOauthRouteUnit(input.routeUnitId)),
    watch(sessionId, listener, signal) {
      check('watch');
      return subscribeOauthSession(sessionId, listener, { signal });
    },
    read: oauth.readOauthSession,
  };
}
