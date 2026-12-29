import { oauthSessionNotFoundMessage } from '../../../shared/oauthRecovery.js';
import type { FastifyRequest } from 'fastify';
import { adminAccountSchemas as schemas } from '../../../shared/adminAccountSchemas.js';
import { oauthOperations } from '../../../shared/oauthOperations.js';
import { requestError } from '../../contracts/adminHttp.js';
import type { bindAdminOperation } from './adminHttp.js';

const errors = {
  404: { description: '提供方、连接或会话不存在或已过期', schema: requestError },
  409: { description: '授权处理中、身份或状态已变更', schema: requestError },
  422: { description: '无法使用该提供方或连接', schema: requestError },
};
type Operation = keyof typeof oauthOperations;
function operation<K extends Operation>(operationId: K) {
  return { ...oauthOperations[operationId], operationId, action: 'oauth.' + operationId, auth: 'admin' as const };
}

type Service = typeof import('../../services/oauth/service.js');
async function execute<T>(name: Operation, request: FastifyRequest, run: (service: Service) => Promise<T>) {
  const { limitOauth } = await import('../../middleware/oauthLimits.js');
  const { getRequestClientIp } = await import('../../middleware/clientIp.js');
  const retryAfter = limitOauth(name, getRequestClientIp(request));
  if (retryAfter) return { status: 429 as const, retryAfter, body: { error: '请求过于频繁，请稍后再试' } };
  const service = await import('../../services/oauth/service.js');
  try {
    return await run(service);
  } catch (error) {
    if (service.isOauthIdentityError(error)) {
      if (error.statusCode === 404) return name === 'submitOAuthCallback' ? missingSession : missing;
      if (error.statusCode === 409) return { status: 409 as const, body: { code: 'OAUTH_CONFLICT', message: '授权正在处理或身份已变更，请重新读取' } };
      if (error.statusCode === 400) return { status: 400 as const, body: { code: 'INVALID_OAUTH', message: '授权参数或回调地址无效' } };
      return { status: 422 as const, body: { code: 'OAUTH_UNAVAILABLE', message: '该连接不支持此授权操作' } };
    }
    throw error;
  }
}
const missing = { status: 404 as const, body: { code: 'OAUTH_NOT_FOUND', message: '提供方、连接或会话不存在或已过期' } };
const missingSession = { status: 404 as const, body: { code: 'OAUTH_NOT_FOUND', message: oauthSessionNotFoundMessage } };
const origin = (request: FastifyRequest) => request.host ? request.protocol + '://' + request.host : undefined;

export function bindOauthOperations(bind: typeof bindAdminOperation) {
  return [
    bind({
      ...operation('listOAuthProviders'), query: schemas.listOAuthProviders.query,
      responses: { 200: { description: '可用提供方、能力与代理默认设置', schema: schemas.listOAuthProviders.response }, 404: errors[404], 409: errors[409], 422: errors[422] },
    }, (_, request) => execute('listOAuthProviders', request, async service => ({
      status: 200 as const, body: { providers: service.listOauthProviders(), defaults: service.getOauthProviderDefaults() },
    }))),
    bind({
      ...operation('startOAuthSession'), params: schemas.startOAuthSession.params, body: schemas.startOAuthSession.body,
      responses: { 201: { description: '授权链接和非机密会话引用', schema: schemas.startOAuthSession.response }, 404: errors[404], 409: errors[409], 422: errors[422] },
    }, ({ params, body }, request) => execute('startOAuthSession', request, async service => {
      if (!service.listOauthProviders().some(item => item.provider === params.provider)) return missing;
      const result = await service.startOauthSession({ ...body, provider: params.provider, requestOrigin: origin(request) });
      return { status: 201 as const, body: result };
    })),
    bind({
      ...operation('getOAuthSession'), params: schemas.getOAuthSession.params,
      responses: { 200: { description: '当前状态或经过核实的只读恢复指引', schema: schemas.getOAuthSession.response }, 404: errors[404], 409: errors[409], 422: errors[422] },
    }, ({ params }, request) => execute('getOAuthSession', request, async service => {
      const body = await service.readOauthSession(params.sessionId);
      return body ? { status: 200 as const, body } : missingSession;
    })),
    bind({
      ...operation('submitOAuthCallback'), params: schemas.submitOAuthCallback.params, body: schemas.submitOAuthCallback.body,
      responses: { 200: { description: '回填后会话状态，终态重放不会再次交换授权码', schema: schemas.submitOAuthCallback.response }, 404: errors[404], 409: errors[409], 422: errors[422] },
    }, ({ params, body }, request) => execute('submitOAuthCallback', request, async service => {
      try {
        return { status: 200 as const, body: await service.submitOauthCallback({ ...params, ...body }) };
      } catch (error) {
        // 回填被拒绝与已消费授权码但初始化失败是两种结果。过期后重放仍是 404。
        if (service.isOauthIdentityError(error) && error.statusCode !== 409) throw error;
        const current = await service.readOauthSession(params.sessionId);
        if (current?.status !== 'error' || current.code === 'identity_conflict') throw error;
        return { status: 200 as const, body: current };
      }
    })),
    bind({
      ...operation('listOAuthConnections'), query: schemas.listOAuthConnections.query,
      responses: { 200: { description: '按账号、站点和分页条件返回脱敏连接', schema: schemas.listOAuthConnections.response }, 404: errors[404], 409: errors[409], 422: errors[422] },
    }, ({ query }, request) => execute('listOAuthConnections', request, async service => ({
      status: 200 as const, body: await service.listAdminOauthConnections(query),
    }))),
    bind({
      ...operation('startOAuthRebind'), params: schemas.startOAuthRebind.params, body: schemas.startOAuthRebind.body,
      responses: { 201: { description: '绑定原账号代次的授权链接和会话引用', schema: schemas.startOAuthRebind.response }, 404: errors[404], 409: errors[409], 422: errors[422] },
    }, ({ params, body }, request) => execute('startOAuthRebind', request, async service => ({
      status: 201 as const, body: await service.startOauthRebind(params.accountId, { ...body, requestOrigin: origin(request) }),
    }))),
    bind({
      ...operation('deleteOAuthConnection'), params: schemas.deleteOAuthConnection.params, body: schemas.deleteOAuthConnection.body,
      responses: { 204: { description: '指定连接已删除', schema: null }, 404: errors[404], 409: errors[409], 422: errors[422] },
    }, ({ params, body }, request) => execute('deleteOAuthConnection', request, async service => {
      try {
        await service.deleteAdminOauthConnection(params.accountId, body);
      } catch (error) {
        if (!(error instanceof service.OauthDeletionSyncError)) throw error;
        return { status: 500 as const, body: { code: 'OAUTH_DELETED_ROUTE_REBUILD_FAILED', message: error.message } };
      }
      return { status: 204 as const };
    })),
  ];
}
