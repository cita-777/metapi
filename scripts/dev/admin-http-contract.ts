import assert from 'node:assert/strict';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Ajv2020 } from 'ajv/dist/2020.js';
import ajvFormats from 'ajv-formats';
import Fastify, { type FastifyInstance, type InjectOptions } from 'fastify';
import { z } from 'zod';
import { createAuxiliaryTypeStore, printNode, zodToTs } from 'zod-to-ts';
import {
  fastifyPath, parameterFields, responsesFor, validateAdminOperations, type AdminHttpOperation,
} from '../../src/server/contracts/adminHttp.js';
import { adminHttpRoutes, publishedOperations } from '../../src/server/routes/api/adminHttp.js';
import { appRouter } from '../../src/server/trpc/router.js';
import { withSiteCases } from './admin-http-site-cases.js';

function jsonSchema(schema: z.ZodType, io: 'input' | 'output') {
  const { $schema, ...value } = z.toJSONSchema(schema, { io, cycles: 'throw' });
  return value;
}

function parameters(location: 'path' | 'query', schema?: z.ZodObject) {
  return parameterFields(schema).map((field) => ({ ...field, in: location }));
}

function documentOperation(op: AdminHttpOperation) {
  const responses = Object.entries(responsesFor(op)).map(([status, { description, schema, stream }]) => [
    status,
    schema ? {
      description,
      content: stream
        ? { 'text/event-stream': { schema: { type: 'string' }, 'x-event-schema': jsonSchema(schema, 'output') } }
        : { 'application/json': { schema: jsonSchema(schema, 'output') } },
    } : { description },
  ] as const);
  return {
    operationId: op.operationId,
    security: [{ [op.auth]: [] }],
    parameters: [...parameters('path', op.params), ...parameters('query', op.query)],
    ...(op.body && {
      requestBody: { required: !op.body.isOptional(), content: { 'application/json': { schema: jsonSchema(op.body, 'input') } } },
    }),
    responses: Object.fromEntries(responses),
  };
}

function clientTypes(operations: readonly AdminHttpOperation[]) {
  const auxiliaryTypeStore = createAuxiliaryTypeStore();
  function typeOf(schema: z.ZodType, io: 'input' | 'output') {
    const { node } = zodToTs(schema, {
      io, auxiliaryTypeStore,
      // strictObject 的 catchall 表示拒绝额外字段。直接输出 string → never 索引会连合法字段也拒绝。
      overrideFunction(value, _ts, options) {
        if (value instanceof z.ZodObject && value.def.catchall instanceof z.ZodNever) {
          return zodToTs(value.strip(), options).node;
        }
      },
    });
    return printNode(node).replaceAll('\n', '\n      ');
  }
  const entries = operations.map((op) => {
    const input = (['params', 'query', 'body'] as const).flatMap((key) => {
      const schema = op[key];
      return schema ? [`      ${key}${schema.isOptional() ? '?' : ''}: ${typeOf(schema, 'input')};`] : [];
    });
    const responses = Object.entries(responsesFor(op)).map(([status, { schema, stream }]) => {
      const type = schema ? typeOf(schema, 'output') : 'undefined';
      return `      ${status}: ${stream ? 'AsyncIterable<' + type + '>' : type};`;
    });
    return [
      `  ${JSON.stringify(op.operationId)}: {`,
      `    method: ${JSON.stringify(op.method)};`,
      `    path: ${JSON.stringify(op.path)};`,
      ...(input.length ? ['    input: {', ...input, '    };'] : ['    input: void;']),
      '    responses: {', ...responses, '    };', '  };',
    ].join('\n');
  });
  return [
    '// 由 npm run admin:contract:generate 生成。',
    ...Array.from(auxiliaryTypeStore.definitions.values(), ({ node }) => printNode(node)),
    'export interface AdminHttpOperations {', ...entries, '}', '',
  ].join('\n');
}

export function generateContract(operations: readonly AdminHttpOperation[]) {
  validateAdminOperations(operations, Object.keys(appRouter._def.procedures));
  const paths: Record<string, Record<string, ReturnType<typeof documentOperation>>> = {};
  for (const op of operations) {
    (paths[op.path] ??= {})[op.method.toLowerCase()] = documentOperation(op);
  }
  const openapi = {
    openapi: '3.1.1',
    info: { title: 'Metapi Admin HTTP API', version: '2' },
    components: { securitySchemes: { admin: { type: 'http', scheme: 'bearer' } } },
    paths,
  };
  return { openapi, client: clientTypes(operations) };
}

/** 只在脚本插件的隔离实例内记录实际注册。 */
export function observeRoutes(app: FastifyInstance) {
  const routes: string[] = [];
  app.addHook('onRoute', ({ method, url }) => {
    for (const verb of [method].flat()) routes.push(`${verb} ${url}`);
  });
  return routes;
}

export function verifyArtifacts(
  operations: readonly AdminHttpOperation[],
  artifacts: { openapi: unknown; client: string },
  routes: readonly string[],
) {
  const generated = generateContract(operations);
  const expected = operations.map((op) => `${op.method} ${fastifyPath(op.path)}`);
  assert.deepStrictEqual([...routes].sort(), expected.sort(), 'Fastify 注册与脚本白名单不一致');
  assert.deepStrictEqual(artifacts.openapi, generated.openapi, 'OpenAPI 与脚本声明不一致');
  assert.equal(artifacts.client, generated.client, '客户端类型与脚本声明不一致');
}

export type WireCase = Pick<InjectOptions, 'query' | 'headers' | 'payload'> & {
  operationId: string;
  params?: Record<string, string | number | boolean>;
  status: number;
  events?: string[];
};

export async function verifyContract(
  operations: readonly AdminHttpOperation[],
  artifacts: ReturnType<typeof generateContract>,
  { app, routes, cases }: { app: FastifyInstance; routes: readonly string[]; cases: readonly WireCase[] },
) {
  verifyArtifacts(operations, artifacts, routes);
  const ajv = new Ajv2020();
  ajvFormats.default(ajv);
  const covered = new Set<string>();
  for (const { operationId, params, status, events: expectedEvents, ...request } of cases) {
    const op = operations.find((operation) => operation.operationId === operationId);
    assert(op, `样例对应的操作未发布 ${operationId}`);
    const url = op.path.replace(/\{(\w+)\}/g, (_, name: string) => {
      assert(params && Object.hasOwn(params, name), `${operationId} 样例缺少路径参数 ${name}`);
      return encodeURIComponent(String(params[name]));
    });
    const response = await app.inject({ ...request, method: op.method, url });
    const label = `${operationId} HTTP ${response.statusCode}`;
    const declared = artifacts.openapi.paths[op.path][op.method.toLowerCase()].responses[response.statusCode];
    assert(declared, `${label} 未声明`);
    // 业务 handler 的非法返回值可能已经被转换成合规的 500，仍须核对样例的预期状态。
    assert.equal(response.statusCode, status, `${label} 与预期 HTTP ${status} 不一致`);
    if (status >= 200 && status < 300) {
      covered.add(operationId);
      const definition = artifacts.openapi.paths[op.path][op.method.toLowerCase()];
      const bodySchema = definition.requestBody?.content['application/json'].schema;
      if (bodySchema) assert(ajv.validate(bodySchema, request.payload), label + ' 样例请求体与 OpenAPI 不一致');
      for (const field of definition.parameters) {
        if (field.in === 'path') assert(ajv.validate(field.schema, params?.[field.name]), label + ' 路径参数与 OpenAPI 不一致');
      }
    }
    if (!declared.content) {
      assert.equal(response.rawPayload.length, 0, `${label} 不应包含正文`);
      continue;
    }
    const mediaType = String(response.headers['content-type']).split(';')[0].trim().toLowerCase();
    const stream = declared.content['text/event-stream'];
    if (stream) {
      assert.equal(mediaType, 'text/event-stream', label);
      const frames = response.body.split('\n\n');
      assert.equal(frames.pop(), '', label + ' 存在残帧');
      const events = frames.map(frame => {
        const match = /^event: (\w+)\ndata: (.+)$/.exec(frame);
        assert(match, label + ' SSE 分帧错误');
        const data: unknown = JSON.parse(match[2]);
        assert(ajv.validate(stream['x-event-schema'], data), label + ' 事件与 OpenAPI 不一致');
        assert(typeof data === 'object' && data !== null && 'type' in data, label + ' 事件缺少类型');
        assert.equal(data.type, match[1], label + ' 事件名不一致');
        return data.type;
      });
      assert.deepEqual(events, expectedEvents, label + ' 事件顺序或终态错误');
      continue;
    }
    assert.equal(mediaType, 'application/json', `${label} Content-Type 与声明不一致`);
    let data: unknown;
    try {
      data = response.json();
    } catch {
      throw new Error(`${label} 响应正文不是有效 JSON`);
    }
    // 直接验证序列化后收到的 JSON，独立于 handler 的 Zod 解析和转换。
    if (!ajv.validate(declared.content['application/json']!.schema, data)) {
      throw new Error(`${label} 响应与 OpenAPI 不一致 ${ajv.errorsText()}`);
    }
  }
  for (const op of operations) {
    assert(covered.has(op.operationId), `${op.operationId} 缺少成功响应样例`);
  }
}

export async function runContractCheck(write = false) {
  const root = resolve(import.meta.dirname, '../..');
  const documentFile = resolve(root, 'src/server/contracts/generated/admin.openapi.json');
  const clientFile = resolve(root, 'src/shared/generated/adminHttp.d.ts');
  const operations = publishedOperations.map(({ operation }) => operation);
  const app = Fastify();
  try {
    await withSiteCases(app, async cases => {
      const routes = observeRoutes(app);
      await app.register(adminHttpRoutes);
      await app.ready();
      if (write) {
        const generated = generateContract(operations);
        mkdirSync(dirname(documentFile), { recursive: true });
        mkdirSync(dirname(clientFile), { recursive: true });
        writeFileSync(documentFile, JSON.stringify(generated.openapi, null, 2) + '\n');
        writeFileSync(clientFile, generated.client);
      }
      await verifyContract(operations, {
        openapi: JSON.parse(readFileSync(documentFile, 'utf8')),
        client: readFileSync(clientFile, 'utf8'),
      }, { app, routes, cases });
    });
    return operations.length;
  } finally {
    await app.close();
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const count = await runContractCheck(process.argv.includes('--write'));
  console.log(`已核对 ${count} 个管理脚本操作、OpenAPI 3.1 和客户端类型。`);
}
