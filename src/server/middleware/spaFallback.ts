import type { FastifyReply, FastifyRequest } from 'fastify';
import { isApiPath, isProxyApiPath, normalizeRequestPath } from './apiPath.js';

export async function spaFallback(request: FastifyRequest, reply: FastifyReply) {
  const path = normalizeRequestPath(request.url);
  if (isApiPath(path)) return reply.code(404).send({ error: '接口不存在' });
  if (isProxyApiPath(path)) return reply.code(404).send({ error: 'Not found' });
  return reply.sendFile('index.html');
}
