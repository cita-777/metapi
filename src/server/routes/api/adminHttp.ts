import type { FastifyInstance, FastifyRequest, RouteHandlerMethod } from 'fastify';
import { z } from 'zod';
import { httpStatusErrorMessage } from '../../../shared/httpStatusErrorMessage.js';
import { fastifyPath, responsesFor, validateAdminOperations, type AdminHttpOperation } from '../../contracts/adminHttp.js';
import { appRouter } from '../../trpc/router.js';

type Binding = { operation: AdminHttpOperation; handler: RouteHandlerMethod };
type Input<Op extends AdminHttpOperation> = {
  [K in 'params' | 'query' | 'body']: Op[K] extends z.ZodType ? z.output<Op[K]> : undefined;
};
type Result<Op extends AdminHttpOperation> = {
  [Status in keyof Op['responses'] & number]: { status: Status } & (
    Op['responses'][Status]['schema'] extends z.ZodType
      ? { body: z.input<Op['responses'][Status]['schema']> }
      : { body?: never }
  );
}[keyof Op['responses'] & number];

export function bindAdminOperation<const Op extends AdminHttpOperation>(
  operation: Op,
  execute: (input: Input<Op>, request: FastifyRequest) => Promise<Result<Op>>,
): Binding {
  const inputSchema = z.strictObject({
    params: operation.params ?? z.strictObject({}),
    query: operation.query ?? z.strictObject({}),
    body: operation.body ?? z.undefined(),
  });
  const responses = responsesFor(operation);
  return {
    operation,
    async handler(request, reply) {
      const input = inputSchema.safeParse({ params: request.params, query: request.query, body: request.body });
      if (!input.success) return reply.code(400).send({ code: 'BAD_REQUEST', message: httpStatusErrorMessage(400) });
      try {
        const result = await execute({
          params: operation.params && input.data.params,
          query: operation.query && input.data.query,
          body: input.data.body,
        } as Input<Op>, request);
        const status: number = result.status;
        const response = responses[status];
        if (!response) throw new Error('未声明的响应状态');
        const body = (response.schema ?? z.undefined()).parse(result.body);
        if (!response.schema) return reply.code(status).send();
        return reply.code(status).type('application/json').send(JSON.stringify(body));
      } catch {
        // 不能把异常内容或未通过校验的响应体交给 Fastify 的默认错误处理器。
        return reply.code(500).send({ code: 'INTERNAL_SERVER_ERROR', message: httpStatusErrorMessage(500) });
      }
    },
  };
}

// 只登记已完成迁移的脚本操作。其他管理路由及专用协议不参与文档生成。
export const publishedOperations: readonly Binding[] = [];

export async function adminHttpRoutes(
  app: FastifyInstance,
  { operations = publishedOperations }: { operations?: readonly Binding[] } = {},
) {
  validateAdminOperations(operations.map(({ operation }) => operation), Object.keys(appRouter._def.procedures));
  for (const { operation, handler } of operations) {
    app.route({ method: operation.method, url: fastifyPath(operation.path), exposeHeadRoute: false, handler });
  }
}
