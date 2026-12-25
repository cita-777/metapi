import { FastifyInstance } from 'fastify';
import { getBackgroundTask, listBackgroundTasks } from '../../services/backgroundTaskService.js';

export async function taskRoutes(app: FastifyInstance) {
  app.get<{ Querystring: { limit?: string } }>('/api/tasks', async (request) => {
    const limit = Number.parseInt(request.query.limit || '50', 10);
    return {
      tasks: listBackgroundTasks(limit),
    };
  });

  app.get<{ Params: { id: string } }>('/api/tasks/:id', async (request, reply) => {
    const task = getBackgroundTask(request.params.id);
    if (!task) {
      return reply.code(404).send({ success: false, message: '没有找到这个后台任务，可能已过期' });
    }
    return {
      success: true,
      task,
    };
  });
}
