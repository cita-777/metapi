import { readFileSync } from 'node:fs';
import Fastify, { type FastifyRequest } from 'fastify';
import ts from 'typescript';
import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';
import { type AdminHttpOperation, validateAdminOperations } from '../../src/server/contracts/adminHttp.js';
import { isPublicApiRoute } from '../../src/server/desktop.js';
import { createAdminAuthHook } from '../../src/server/middleware/apiPath.js';
import { adminHttpRoutes, bindAdminOperation, publishedOperations } from '../../src/server/routes/api/adminHttp.js';
import { generateContract, observeRoutes, runContractCheck, verifyArtifacts, verifyContract } from './admin-http-contract.js';

const example = {
  operationId: 'renameWidget',
  action: 'widgets.rename',
  method: 'PATCH',
  path: '/api/widgets/{id}',
  auth: 'admin',
  params: z.strictObject({ id: z.int().positive() }),
  query: z.strictObject({
    view: z.enum(['name', 'full']).optional(),
    limit: z.int().positive().optional(),
    ratio: z.number().optional(),
    active: z.boolean().optional(),
  }),
  body: z.strictObject({ name: z.string().min(1) }),
  responses: {
    200: { description: '已改名', schema: z.strictObject({ id: z.int(), name: z.string() }) },
    409: { description: '名称已被使用', schema: z.strictObject({ code: z.literal('TAKEN') }) },
  },
} as const satisfies AdminHttpOperation;

const request = { method: 'PATCH', url: '/api/widgets/7?view=name', payload: { name: '示例' } } as const;
const success = { operationId: example.operationId, params: { id: 7 }, payload: request.payload, status: 200 };

describe('管理脚本 HTTP 契约', () => {
  it('只发布落地的脚本操作，生产声明和已入库产物一致', async () => {
    const allowed = [
      'listSites', 'getSite', 'listCheckinPresets', 'detectSiteCheckin', 'detectSite', 'createSite', 'patchSite',
      'probeSite', 'streamSiteProbe', 'listAccounts', 'verifyAccount', 'createAccount', 'replaceAccountSession',
      'listOAuthProviders', 'startOAuthSession', 'getOAuthSession', 'submitOAuthCallback', 'listOAuthConnections',
      'startOAuthRebind', 'deleteOAuthConnection', 'listCheckinLogs',
    ];
    expect(publishedOperations.map(({ operation }) => operation.operationId).sort()).toEqual(allowed.sort());
    await expect(runContractCheck()).resolves.toBe(21);
  });

  it('中英文迁移表的调用方法、操作名和成功状态码都与公开契约一致', () => {
    const expected = publishedOperations.map(({ operation }) => [
      operation.method + ' ' + operation.path,
      operation.operationId,
      Object.keys(operation.responses).find(code => code.startsWith('2')),
    ]).sort();
    for (const file of ['docs/management-api.md', 'docs/en/management-api.md']) {
      const guide = readFileSync(new URL('../../' + file, import.meta.url), 'utf8');
      const rows = [...guide.matchAll(/^\|[^|\n]+\|\s*`([A-Z]+ \/api\/[^`\n]+)`\s*\|\s*`(\w+)`\s*\|\s*(2\d\d)\b/gm)]
        .map(([, path, id, status]) => [path, id, status]).sort();
      expect(rows, file).toEqual(expected);
    }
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
        { name: 'id', in: 'path', required: true, schema: { type: 'integer', exclusiveMinimum: 0 } },
        { name: 'view', in: 'query', required: false, schema: { enum: ['name', 'full'] } },
        { name: 'limit', in: 'query', required: false, schema: { type: 'integer', exclusiveMinimum: 0 } },
        { name: 'ratio', in: 'query', required: false, schema: { type: 'number' } },
        { name: 'active', in: 'query', required: false, schema: { type: 'boolean' } },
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
      const input: Op['input'] = { params: { id: 7 }, query: { limit: 10, ratio: 0.25, active: false }, body: { name: "示例" } };
      const result: Op['responses'][200] = { id: 7, name: input.body.name };
      // @ts-expect-error 路径参数必须是数字
      input.params.id = "7";
      // @ts-expect-error 不能把字符串当作布尔参数
      input.query.active = "false";
      // @ts-expect-error 分页参数必须是数字
      input.query.limit = "10";
      // @ts-expect-error 不允许旧参数
      input.query.view = "legacy";
      // @ts-expect-error 缺少必填字段
      const missing: Op['input']['body'] = {};
      // @ts-expect-error 响应 ID 必须为数字
      result.id = "7";
    `;
    const file = 'admin-http-test.ts';
    const options = { strict: true, noEmit: true, types: [], target: ts.ScriptTarget.ES2022, lib: ['lib.es2022.d.ts'] };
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
      verifyArtifacts([example], generateContract([example]), routes);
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
      expect(execute.mock.calls[0][0]).toEqual({ params: { id: 7 }, query: { view: 'name' }, body: request.payload });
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

  it('用 OpenAPI 核对成功、冲突、请求解析错误和正文过大的实际响应', async () => {
    const app = Fastify({ bodyLimit: 64 });
    const routes = observeRoutes(app);
    const execute = vi.fn().mockResolvedValueOnce({ status: 200, body: { id: 7, name: '示例' } })
      .mockResolvedValueOnce({ status: 409, body: { code: 'TAKEN' } });
    try {
      await app.register(adminHttpRoutes, { operations: [bindAdminOperation(example, execute)] });
      const headers = { 'content-type': 'application/json' };
      await verifyContract([example], generateContract([example]), {
        app, routes,
        cases: [
          success, { ...success, status: 409 },
          { ...success, status: 400, payload: '{"name":"sentinel"', headers },
          { ...success, status: 400, payload: { name: 7 } },
          { ...success, status: 413, payload: { name: 'x'.repeat(80) } },
          { ...success, status: 415, payload: 'sentinel', headers: { 'content-type': 'application/xml' } },
          { ...success, status: 415, payload: 'sentinel', headers: { 'content-type': 'text/plain' } },
        ],
      });
      expect(execute).toHaveBeenCalledTimes(2);
      const malformed = await app.inject({ ...request, headers, payload: '{"sentinel":' });
      expect(malformed.json()).toEqual({ code: 'BAD_REQUEST', message: '请求参数无效（HTTP 400）' });
      const unsupported = await app.inject({ ...request, headers: { 'content-type': 'application/xml' }, payload: 'sentinel' });
      expect(unsupported.json()).toEqual({ code: 'UNSUPPORTED_MEDIA_TYPE', message: '不支持的请求内容类型（HTTP 415）' });
    } finally {
      await app.close();
    }
  });

  it('同级路由仍可用 Fastify 原有的纯文本解析器和错误格式', async () => {
    const app = Fastify();
    try {
      await app.register(adminHttpRoutes, { operations: [bindAdminOperation(example, vi.fn())] });
      app.post('/other', async (req) => req.body);
      const text = { method: 'POST', url: '/other', payload: 'hello', headers: { 'content-type': 'text/plain' } } as const;
      expect((await app.inject(text)).body).toBe('hello');
      const malformed = await app.inject({ ...text, headers: { 'content-type': 'application/json' } });
      expect(malformed.json()).toMatchObject({ statusCode: 400, error: 'Bad Request' });
    } finally {
      await app.close();
    }
  });

  it.each([
    { body: { id: '7', name: '示例' }, error: /OpenAPI.*id.*integer/ },
    { body: { id: 7, name: '示例', extra: true }, error: /OpenAPI.*additional properties/ },
    { body: 'text', type: 'text/plain', error: /Content-Type/ },
    { body: 'bad json', error: /有效 JSON/ },
    { body: { id: 7, name: '示例' }, status: 201, error: /HTTP 201 未声明/ },
  ])('独立校验发现最终 HTTP 响应与声明不符 $error', async ({ body, type, status, error }) => {
    const app = Fastify();
    const routes = observeRoutes(app);
    try {
      // 故意让底层路由跳过 Zod，注册路径和文档都正确，错误只出现在最终 HTTP 响应里。
      app.patch('/api/widgets/:id', async (_req, reply) => reply.code(status ?? 200).type(type ?? 'application/json').send(body));
      await expect(verifyContract([example], generateContract([example]), {
        app, routes, cases: [success],
      })).rejects.toThrow(error);
    } finally {
      await app.close();
    }
  });

  it('拒绝缺少成功样例和无正文响应中实际发出的字节', async () => {
    const app = Fastify();
    const routes = observeRoutes(app);
    const op = { ...example, responses: { 205: { description: '重置', schema: null } } };
    const artifacts = generateContract([op]);
    try {
      app.patch('/api/widgets/:id', async (_req, reply) => reply.code(205).send('unexpected'));
      await expect(verifyContract([op], artifacts, { app, routes, cases: [] })).rejects.toThrow('缺少成功响应样例');
      await expect(verifyContract([op], artifacts, {
        app, routes, cases: [{ ...success, status: 205 }],
      })).rejects.toThrow('HTTP 205 不应包含正文');
    } finally {
      await app.close();
    }
  });

  it('非法返回值被运行时转为已声明的 500 也不能通过成功样例', async () => {
    const app = Fastify();
    const routes = observeRoutes(app);
    const execute = vi.fn().mockResolvedValue({ status: 200, body: { id: '7', name: '示例' } });
    try {
      await app.register(adminHttpRoutes, { operations: [bindAdminOperation(example, execute)] });
      await expect(verifyContract([example], generateContract([example]), {
        app, routes, cases: [success],
      })).rejects.toThrow('HTTP 500 与预期 HTTP 200 不一致');
    } finally {
      await app.close();
    }
  });

  it('路径和查询按声明解析数字、布尔值，拒绝部分可解析的字符串和重复值', async () => {
    const app = Fastify();
    const execute = vi.fn().mockResolvedValue({ status: 200, body: { id: 7, name: '示例' } });
    try {
      await app.register(adminHttpRoutes, { operations: [bindAdminOperation(example, execute)] });
      for (const suffix of [
        'abc', '7.5', '7.0', '7abc', '0', '9007199254740992', '7?limit=', '7?limit=7.5', '7?limit=7abc',
        '7?limit=1&limit=2', '7?ratio=NaN', '7?ratio=Infinity', '7?ratio=1e999', '7?ratio=0x10',
        '7?ratio=', '7?active=', '7?active=0', '7?active=False',
      ]) {
        const response = await app.inject({ ...request, url: `/api/widgets/${suffix}` });
        expect(response.statusCode, suffix).toBe(400);
      }
      expect(execute).not.toHaveBeenCalled();
      for (const active of [true, false]) {
        const response = await app.inject({ ...request, url: `/api/widgets/7?limit=10&ratio=-2.5e-1&active=${active}` });
        expect(response.statusCode).toBe(200);
        expect(execute).toHaveBeenLastCalledWith({
          params: { id: 7 }, query: { limit: 10, ratio: -0.25, active }, body: request.payload,
        }, expect.anything());
      }
    } finally {
      await app.close();
    }
  });

  it.each([204, 205, 304])('拒绝为 %i 声明响应正文', async (status) => {
    const operation = { ...example, responses: { ...example.responses, [status]: { description: '无正文', schema: z.string() } } };
    expect(() => generateContract([operation])).toThrow(String(status));
    const app = Fastify();
    try {
      await expect(app.register(adminHttpRoutes, { operations: [bindAdminOperation(operation, vi.fn())] })).rejects.toThrow(String(status));
    } finally {
      await app.close();
    }
  });

  it.each([400, 401, 403, 413, 415, 429, 500])('拒绝覆盖公共 %i 错误格式', (status) => {
    const error = { description: '自定义错误', schema: z.strictObject({ reason: z.string() }) };
    const operation = { ...example, responses: { ...example.responses, [status]: error } };
    expect(() => validateAdminOperations([operation], [])).toThrow(String(status));
    expect(() => generateContract([operation])).toThrow(String(status));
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
      expect(() => verifyArtifacts([read.operation], generateContract([read.operation]), routes)).toThrow('Fastify');
      const url = '/api/widget';
      const headers = { authorization: 'Bearer synthetic' };
      await verifyContract(operations, artifacts, {
        app, routes, cases: [
          { operationId: 'widgetName', status: 401 },
          { operationId: 'widgetName', status: 200, headers },
          { operationId: 'removeWidget', status: 204, headers },
        ],
      });
      expect(artifacts.openapi.paths[url].delete.responses[204]).toEqual({ description: '已移除' });
    } finally {
      await app.close();
    }
  });

  it('发现漏注册、多注册、文档或客户端缺项、额外操作及不兼容的输入输出', () => {
    const expected = generateContract([example]);
    const routes = ['PATCH /api/widgets/:id'];
    for (const actual of [[], [...routes, 'POST /api/extra']]) {
      expect(() => verifyArtifacts([example], expected, actual)).toThrow('Fastify');
    }
    for (const drift of [
      [],
      [example, { ...example, operationId: 'extra', action: 'widgets.extra', method: 'POST' as const }],
      [{ ...example, body: z.strictObject({ name: z.number() }) }],
      [{ ...example, responses: { ...example.responses, 200: { description: '已改名', schema: z.strictObject({ id: z.string() }) } } }],
    ]) {
      const { openapi, client } = generateContract(drift);
      expect(() => verifyArtifacts([example], { ...expected, openapi }, routes)).toThrow('OpenAPI');
      expect(() => verifyArtifacts([example], { ...expected, client }, routes)).toThrow('客户端类型');
    }
  });

  it('禁止同义的内部过程和脚本写操作共存，拒绝重复路径和缺失路径参数', () => {
    expect(() => validateAdminOperations([example], ['widgets.rename'])).toThrow('tRPC');
    expect(() => generateContract([{ ...example, action: 'routes.defaults' }])).toThrow('tRPC');
    expect(() => generateContract([example, { ...example, operationId: 'other', action: 'widgets.other' }])).toThrow('重复');
    expect(() => generateContract([{ ...example, path: '/api/widgets/{key}' }])).toThrow('路径参数');
  });
});
