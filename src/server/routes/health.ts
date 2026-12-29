import type { FastifyInstance } from 'fastify';
import { getCurrentRuntimeVersion } from '../services/updateCenterVersionService.js';

export async function healthRoute(app: FastifyInstance) {
  // 切换版本指针时，新进程可能尚未就绪。探针只报告当前进程启动时的版本。
  const version = getCurrentRuntimeVersion();
  app.get('/healthz', async () => ({ status: 'ok', ready: true, version }));
}
