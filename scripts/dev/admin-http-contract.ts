import assert from 'node:assert/strict';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import Fastify, { type FastifyInstance } from 'fastify';
import { z } from 'zod';
import { createAuxiliaryTypeStore, printNode, zodToTs } from 'zod-to-ts';
import {
  fastifyPath, responsesFor, validateAdminOperations, type AdminHttpOperation,
} from '../../src/server/contracts/adminHttp.js';
import { adminHttpRoutes, publishedOperations } from '../../src/server/routes/api/adminHttp.js';
import { appRouter } from '../../src/server/trpc/router.js';

function jsonSchema(schema: z.ZodType, io: 'input' | 'output') {
  const { $schema, ...value } = z.toJSONSchema(schema, { io, cycles: 'throw' });
  return value;
}

function parameters(location: 'path' | 'query', schema?: z.ZodObject) {
  if (!schema) return [];
  const { properties, required } = jsonSchema(schema, 'input');
  return Object.entries(properties ?? {}).map(([name, field]) => ({
    name, in: location, required: location === 'path' || Boolean(required?.includes(name)), schema: field,
  }));
}

function documentOperation(op: AdminHttpOperation) {
  const responses = Object.entries(responsesFor(op)).map(([status, { description, schema }]) => [
    status,
    schema
      ? { description, content: { 'application/json': { schema: jsonSchema(schema, 'output') } } }
      : { description },
  ]);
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
    const responses = Object.entries(responsesFor(op)).map(([status, { schema }]) =>
      `      ${status}: ${schema ? typeOf(schema, 'output') : 'undefined'};`);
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

export function verifyContract(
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

export async function runContractCheck(write = false) {
  const root = resolve(import.meta.dirname, '../..');
  const documentFile = resolve(root, 'src/server/contracts/generated/admin.openapi.json');
  const clientFile = resolve(root, 'src/shared/generated/adminHttp.d.ts');
  const operations = publishedOperations.map(({ operation }) => operation);
  const app = Fastify();
  try {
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
    verifyContract(operations, {
      openapi: JSON.parse(readFileSync(documentFile, 'utf8')),
      client: readFileSync(clientFile, 'utf8'),
    }, routes);
    return operations.length;
  } finally {
    await app.close();
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const count = await runContractCheck(process.argv.includes('--write'));
  console.log(`已核对 ${count} 个管理脚本操作、OpenAPI 3.1 和客户端类型。`);
}
