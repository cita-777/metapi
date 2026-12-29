import { z } from 'zod';
import { isPublicApiRoute } from '../desktop.js';

export type AdminHttpOperation = {
  operationId: string;
  /** 与内部过程共用的领域操作名，用于识别 operationId 不同的同义写入。 */
  action: string;
  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  path: `/api/${string}`;
  auth: 'admin';
  params?: z.ZodObject;
  query?: z.ZodObject;
  body?: z.ZodType;
  responses: Record<number, { description: string; schema: z.ZodType | null; stream?: true }>;
};

const authError = z.strictObject({ error: z.string() });
export const requestError = z.strictObject({ code: z.string(), message: z.string() });
const commonResponses = {
  400: { description: '请求参数无效', schema: requestError },
  401: { description: '缺少管理员凭据', schema: authError },
  403: { description: '管理员凭据或来源地址未通过验证', schema: authError },
  413: { description: '请求内容过大', schema: requestError },
  415: { description: '不支持的请求内容类型', schema: requestError },
  429: { description: '请求过于频繁', schema: authError },
  500: { description: '服务异常', schema: requestError },
};

export function responsesFor(operation: AdminHttpOperation): AdminHttpOperation['responses'] {
  return { ...operation.responses, ...commonResponses };
}

/** URL 参数只支持单个标量，解析器和文档都按同一个输入类型处理。 */
export function parameterFields(schema?: z.ZodObject) {
  if (!schema) return [];
  const { properties, required } = z.toJSONSchema(schema, { io: 'input', cycles: 'throw' });
  return Object.entries(properties ?? {}).map(([name, field]) => {
    if (typeof field === 'boolean' ||
        (field.type !== 'string' && field.type !== 'integer' && field.type !== 'number' && field.type !== 'boolean')) {
      throw new Error(`不支持的 URL 参数类型 ${name}`);
    }
    return { name, required: Boolean(required?.includes(name)), schema: { ...field, type: field.type } };
  });
}

export function fastifyPath(path: string) {
  return path.replace(/\{(\w+)\}/g, ':$1');
}

export function validateAdminOperations(operations: readonly AdminHttpOperation[], procedures: readonly string[]) {
  const ids = new Set<string>();
  const actions = new Set<string>();
  const routes = new Set<string>();
  for (const op of operations) {
    const route = `${op.method} ${op.path.replace(/\{\w+\}/g, '{}')}`;
    if (ids.has(op.operationId) || actions.has(op.action) || routes.has(route)) {
      throw new Error(`重复的脚本操作 ${op.operationId}`);
    }
    ids.add(op.operationId);
    actions.add(op.action);
    routes.add(route);
    if (procedures.includes(op.action) || procedures.includes(op.operationId)) {
      throw new Error(`脚本操作与内部 tRPC 重复 ${op.action}`);
    }
    if (op.auth !== 'admin' || isPublicApiRoute(op.path) || /^\/api\/trpc(?:\/|$)/.test(op.path)) {
      throw new Error(`脚本操作必须使用独立的管理鉴权路径 ${op.path}`);
    }
    const params = Object.keys(op.params?.shape ?? {}).sort();
    const placeholders = Array.from(op.path.matchAll(/\{(\w+)\}/g), (match) => match[1]).sort();
    if (params.join(',') !== placeholders.join(',') || params.some((key) => op.params?.shape[key].isOptional())) {
      throw new Error(`路径参数与声明不一致 ${op.path}`);
    }
    if (op.method === 'GET' && op.body) throw new Error(`GET 不接受请求体 ${op.path}`);
    for (const [status, response] of Object.entries(op.responses)) {
      if (Object.hasOwn(commonResponses, status)) throw new Error(`禁止覆盖公共错误响应 ${status} ${op.operationId}`);
      if (!/^[2-5]\d\d$/.test(status)) throw new Error(`无效的响应状态码 ${status} ${op.operationId}`);
      if (response.stream && (!response.schema || status !== '200')) throw new Error('流式响应需要 200 和事件声明');
      if (['204', '205', '304'].includes(status) && response.schema !== null) {
        throw new Error(`${status} 响应禁止声明正文 ${op.operationId}`);
      }
    }
    if (!Object.keys(op.responses).some((status) => /^2\d\d$/.test(status))) {
      throw new Error(`缺少成功响应 ${op.operationId}`);
    }
  }
}
