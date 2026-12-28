import Fastify, { type FastifyRequest } from 'fastify';
import ts from 'typescript';
import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';
import { type AdminHttpOperation, validateAdminOperations } from '../../src/server/contracts/adminHttp.js';
import { isPublicApiRoute } from '../../src/server/desktop.js';
import { createAdminAuthHook } from '../../src/server/middleware/apiPath.js';
import { adminHttpRoutes, bindAdminOperation } from '../../src/server/routes/api/adminHttp.js';
import { generateContract, observeRoutes, runContractCheck, verifyContract } from './admin-http-contract.js';

const example = {
  operationId: 'renameWidget',
  action: 'widgets.rename',
  method: 'PATCH',
  path: '/api/widgets/{id}',
  auth: 'admin',
  params: z.strictObject({ id: z.string().regex(/^\d+$/) }),
  query: z.strictObject({ view: z.enum(['name', 'full']).optional() }),
  body: z.strictObject({ name: z.string().min(1) }),
  responses: {
    200: { description: '已改名', schema: z.strictObject({ id: z.int(), name: z.string() }) },
    409: { description: '名称已被使用', schema: z.strictObject({ code: z.literal('TAKEN') }) },
  },
} as const satisfies AdminHttpOperation;

const request = { method: 'PATCH', url: '/api/widgets/7?view=name', payload: { name: '示例' } } as const;

describe('管理脚本 HTTP 契约', () => {
  it('只发布落地的脚本操作，生产声明和已入库产物一致', async () => {
    await expect(runContractCheck()).resolves.toBe(0);
  });

  it('从同一声明派生路径、查询参数、请求体、管理鉴权、响应和客户端类型', () => {
    const { openapi, client } = generateContract([example]);
    expect(openapi.openapi).toBe('3.1.1');
    expect(openapi.components.securitySchemes.admin).toEqual({ type: 'http', scheme: 'bearer' });
    const operation = openapi.paths[example.path].patch;
    expect(operation).toMatchObject({
      operationId: 'renameWidget',
      security: [{ admin: [] }],
      parameters: [
        { name: 'id', in: 'path', required: true, schema: { pattern: '^\\d+$' } },
        { name: 'view', in: 'query', required: false, schema: { enum: ['name', 'full'] } },
      ],
      requestBody: { required: true, content: { 'application/json': { schema: { required: ['name'] } } } },
      responses: {
        200: { content: { 'application/json': { schema: { required: ['id', 'name'] } } } },
        401: { description: '缺少管理员凭据' },
        409: { content: { 'application/json': { schema: { properties: { code: { const: 'TAKEN' } } } } } },
      },
    });

    // 编译实际生成的声明，同时确认合法值可用、非法值触发预期的类型错误。
    const source = client + `
      type Op = AdminHttpOperations['renameWidget'];
      const input: Op['input'] = { params: { id: "7" }, query: {}, body: { name: "示例" } };
      const result: Op['responses'][200] = { id: 7, name: input.body.name };
      // @ts-expect-error 不允许旧参数
      input.query.view = "legacy";
      // @ts-expect-error 缺少必填字段
      const missing: Op['input']['body'] = {};
      // @ts-expect-error 响应 ID 必须为数字
      result.id = "7";
    `;
    const file = 'admin-http-test.ts';
    const options = { strict: true, noEmit: true, types: [], target: ts.ScriptTarget.ES2022 };
    const host = ts.createCompilerHost(options);
    const original = host.getSourceFile;
    host.getSourceFile = (name, ...args) => name === file ? ts.createSourceFile(file, source, options.target, true) : original(name, ...args);
    const program = ts.createProgram([file], options, host);
    expect(ts.getPreEmitDiagnostics(program).map((diagnostic) => diagnostic.messageText)).toEqual([]);
  });

  it('核对实际 Fastify 注册和请求，拒绝不兼容输入和未声明的输出', async () => {
    const app = Fastify();
    const routes = observeRoutes(app);
    const execute = vi.fn().mockResolvedValueOnce({ status: 200, body: { id: 7, name: '示例' } })
      .mockResolvedValueOnce({ status: 409, body: { code: 'TAKEN' } })
      .mockResolvedValueOnce({ status: 200, body: { id: '7', name: 'sentinel' } })
      .mockResolvedValueOnce({ status: 200, body: { id: 7, name: '示例', token: 'sentinel' } })
      .mockResolvedValueOnce({ status: 201, body: { id: 7, name: 'sentinel' } });
    try {
      await app.register(adminHttpRoutes, { operations: [bindAdminOperation(example, execute)] });
      await app.ready();
      verifyContract([example], generateContract([example]), routes);
      for (const invalid of [
        { ...request, url: '/api/widgets/bad' },
        { ...request, url: '/api/widgets/7?view=legacy' },
        { ...request, payload: { name: 5 } },
        { ...request, payload: { name: '示例', token: 'sentinel' } },
      ]) {
        const result = await app.inject(invalid);
        expect(result.statusCode).toBe(400);
        expect(result.body).not.toContain('sentinel');
      }
      expect(execute).not.toHaveBeenCalled();
      const response = await app.inject(request);
      expect(response.statusCode).toBe(200);
      expect(response.json()).toEqual({ id: 7, name: '示例' });
      expect(execute.mock.calls[0][0]).toEqual({ params: { id: '7' }, query: { view: 'name' }, body: request.payload });
      const conflict = await app.inject(request);
      expect(conflict.statusCode).toBe(409);
      expect(conflict.json()).toEqual({ code: 'TAKEN' });
      for (let i = 0; i < 3; i++) {
        const failure = await app.inject(request);
        expect(failure.statusCode).toBe(500);
        expect(failure.body).not.toContain('sentinel');
      }
    } finally {
      await app.close();
    }
  });

  it('同一路径可以声明多种方法，鉴权、无参查询、无正文响应和额外注册均可核对', async () => {
    const read = bindAdminOperation({
      operationId: 'widgetName', action: 'widgets.name', method: 'GET', path: '/api/widget', auth: 'admin',
      responses: { 200: { description: '名称', schema: z.string() } },
    }, async () => ({ status: 200 as const, body: '示例' }));
    const remove = bindAdminOperation({
      operationId: 'removeWidget', action: 'widgets.remove', method: 'DELETE', path: '/api/widget', auth: 'admin',
      responses: { 204: { description: '已移除', schema: null } },
    }, async () => ({ status: 204 as const }));
    const operations = [read.operation, remove.operation];
    const artifacts = generateContract(operations);
    const app = Fastify();
    const routes = observeRoutes(app);
    app.addHook('onRequest', createAdminAuthHook(async (req: FastifyRequest, reply) => {
      if (!req.headers.authorization) reply.code(401).send({ error: '缺少管理员凭据' });
    }, isPublicApiRoute));
    try {
      await app.register(adminHttpRoutes, { operations: [read, remove] });
      verifyContract(operations, artifacts, routes);
      app.post('/api/unlisted', async () => ({}));
      expect(() => verifyContract(operations, artifacts, routes)).toThrow('Fastify');
      const url = '/api/widget';
      const headers = { authorization: 'Bearer synthetic' };
      expect((await app.inject({ url })).statusCode).toBe(401);
      expect((await app.inject({ url, headers })).json()).toBe('示例');
      const removed = await app.inject({ method: 'DELETE', url, headers });
      expect(removed.statusCode).toBe(204);
      expect(removed.body).toBe('');
      expect(artifacts.openapi.paths[url].delete.responses[204]).toEqual({ description: '已移除' });
    } finally {
      await app.close();
    }
  });

  it('发现漏注册、多注册、文档或客户端缺项、额外操作及不兼容的输入输出', () => {
    const expected = generateContract([example]);
    const routes = ['PATCH /api/widgets/:id'];
    for (const actual of [[], [...routes, 'POST /api/extra']]) {
      expect(() => verifyContract([example], expected, actual)).toThrow('Fastify');
    }
    for (const drift of [
      [],
      [example, { ...example, operationId: 'extra', action: 'widgets.extra', method: 'POST' as const }],
      [{ ...example, body: z.strictObject({ name: z.number() }) }],
      [{ ...example, responses: { ...example.responses, 200: { description: '已改名', schema: z.strictObject({ id: z.string() }) } } }],
    ]) {
      const { openapi, client } = generateContract(drift);
      expect(() => verifyContract([example], { ...expected, openapi }, routes)).toThrow('OpenAPI');
      expect(() => verifyContract([example], { ...expected, client }, routes)).toThrow('客户端类型');
    }
  });

  it('禁止同义的内部过程和脚本写操作共存，拒绝重复路径和缺失路径参数', () => {
    expect(() => validateAdminOperations([example], ['widgets.rename'])).toThrow('tRPC');
    expect(() => generateContract([{ ...example, action: 'routes.defaults' }])).toThrow('tRPC');
    expect(() => generateContract([example, { ...example, operationId: 'other', action: 'widgets.other' }])).toThrow('重复');
    expect(() => generateContract([{ ...example, path: '/api/widgets/{key}' }])).toThrow('路径参数');
  });
});
