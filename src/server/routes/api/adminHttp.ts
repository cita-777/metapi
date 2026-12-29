import { bindOauthOperations } from './oauthOperations.js';
import type { FastifyInstance, FastifyReply, FastifyRequest, RouteHandlerMethod } from 'fastify';
import { z } from 'zod';
import { httpStatusErrorMessage } from '../../../shared/httpStatusErrorMessage.js';
import { fastifyPath, parameterFields, responsesFor, validateAdminOperations, type AdminHttpOperation } from '../../contracts/adminHttp.js';
import { bindCheckinLogs } from './checkin.js';
import { bindSiteOperations } from './sites.js';
import { bindAccountOperations } from './accounts.js';
import { appRouter } from '../../trpc/router.js';

type Binding = { operation: AdminHttpOperation; handler: RouteHandlerMethod };
type Input<Op extends AdminHttpOperation> = {
  [K in 'params' | 'query' | 'body']: Op[K] extends z.ZodType ? z.output<Op[K]> : undefined;
};
type Result<Op extends AdminHttpOperation> = {
  [Status in keyof Op['responses'] & number]: { status: Status } & (
    Op['responses'][Status] extends { stream: true }
      ? { stream: (reply: FastifyReply) => Promise<void>; body?: never }
      : Op['responses'][Status]['schema'] extends z.ZodType
      ? { body: z.input<Op['responses'][Status]['schema']> }
      : { body?: never }
  );
}[keyof Op['responses'] & number] | { status: 429; body: { error: string }; retryAfter: number } | { status: 400 | 500; body: { code: string; message: string } };

const wireScalar = {
  integer: z.string().regex(/^-?(?:0|[1-9]\d*)$/).transform(Number).pipe(z.int()),
  number: z.string().regex(/^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?$/).transform(Number).pipe(z.number()),
  boolean: z.enum(['true', 'false']).transform((value) => value === 'true'),
  string: z.string(),
};

function urlParameters(schema?: z.ZodObject) {
  if (!schema) return z.strictObject({});
  const fields = parameterFields(schema).map(({ name, schema: field }) => [
    // 自带预处理的字段保留原始字面量，由声明校验（如签到历史允许 0/1，拒绝 -0）。
    name, (schema.shape[name] instanceof z.ZodPreprocess ? z.string() : wireScalar[field.type]).optional(),
  ]);
  // 先完整解析线上的字符串，再由原声明校验必填、范围、枚举和默认值。
  return z.strictObject(Object.fromEntries(fields)).pipe(schema);
}

const errorCodes = {
  400: 'BAD_REQUEST', 413: 'PAYLOAD_TOO_LARGE', 415: 'UNSUPPORTED_MEDIA_TYPE', 500: 'INTERNAL_SERVER_ERROR',
};

function sendError(reply: FastifyReply, status: keyof typeof errorCodes) {
  return reply.code(status).send({ code: errorCodes[status], message: httpStatusErrorMessage(status) });
}

export function bindAdminOperation<const Op extends AdminHttpOperation>(
  operation: Op,
  execute: (input: Input<Op>, request: FastifyRequest) => Promise<Result<Op>>,
): Binding {
  const inputSchema = z.strictObject({
    params: urlParameters(operation.params),
    query: urlParameters(operation.query),
    body: operation.body ?? z.undefined(),
  });
  const responses = responsesFor(operation);
  return {
    operation,
    async handler(request, reply) {
      reply.header('Cache-Control', 'no-store');
      const input = inputSchema.safeParse({ params: request.params, query: request.query, body: request.body });
      if (!input.success) return sendError(reply, 400);
      try {
        const result = await execute({
          params: operation.params && input.data.params,
          query: operation.query && input.data.query,
          body: input.data.body,
        } as Input<Op>, request);
        const status: number = result.status;
        if ('retryAfter' in result) reply.header('retry-after', String(result.retryAfter));
        const response = responses[status];
        if (!response) throw new Error('未声明的响应状态');
        if (response.stream) {
          if (!('stream' in result)) throw new Error('缺少事件流');
          await result.stream(reply);
          return reply;
        }
        const body = (response.schema ?? z.undefined()).parse(result.body);
        if (!response.schema) return reply.code(status).send();
        return reply.code(status).type('application/json').send(JSON.stringify(body));
      } catch {
        // 不能把异常内容或未通过校验的响应体交给 Fastify 的默认错误处理器。
        if (reply.sent) return reply;
        return sendError(reply, 500);
      }
    },
  };
}

// 只登记已完成迁移的脚本操作。其他管理路由及专用协议不参与文档生成。
export const publishedOperations: readonly Binding[] = [
  ...bindSiteOperations(bindAdminOperation), ...bindAccountOperations(bindAdminOperation),
  ...bindOauthOperations(bindAdminOperation), bindCheckinLogs(bindAdminOperation),
];

export async function adminHttpRoutes(
  app: FastifyInstance,
  { operations = publishedOperations }: { operations?: readonly Binding[] } = {},
) {
  validateAdminOperations(operations.map(({ operation }) => operation), Object.keys(appRouter._def.procedures));
  // Fastify 在进入 handler 前解析正文。仅在这个插件内收窄内容类型和错误格式。
  app.removeContentTypeParser('text/plain');
  app.setErrorHandler((error, _request, reply) => {
    const status = error instanceof Error && 'statusCode' in error ? error.statusCode : undefined;
    return sendError(reply, status === 400 || status === 413 || status === 415 ? status : 500);
  });
  for (const { operation, handler } of operations) {
    app.route({ method: operation.method, url: fastifyPath(operation.path), exposeHeadRoute: false, handler });
  }
}
