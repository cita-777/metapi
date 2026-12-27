import '../../test-fixtures/isolatedDb.js';
import { createServer, type IncomingHttpHeaders, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ClaudeAdapter } from './claude.js';
import { NewApiAdapter } from './newApi.js';
import { Sub2ApiAdapter } from './sub2api.js';
import { OpenAiAdapter } from './openai.js';
import { GeminiAdapter } from './gemini.js';
import { CODEX_CLIENT_VERSION } from '../../shared/codexClientIdentity.js';
import { CodexAdapter, extractCodexModelIds } from './codex.js';
import { extractAntigravityModelIds } from './antigravity.js';
import { collectModelPages } from './modelPages.js';
import { clearModelContextLengthCache, getAllModelContextLengths, getModelContextLength, setModelContextLengths } from '../modelContextLengthCache.js';

const servers: ReturnType<typeof createServer>[] = [];
const accessToken = 'nap_' + '0'.repeat(43);

it('内置授权的目录提取也会拒绝显式失败的模型列表', () => {
  const models = [{ id: 'demo' }];
  expect(() => extractCodexModelIds({ success: false, data: models })).toThrow('模型获取失败');
  expect(() => extractAntigravityModelIds({ success: false, models })).toThrow('模型获取失败');
  expect(extractCodexModelIds({ data: models })).toEqual(['demo']);
  expect(extractAntigravityModelIds({ models })).toEqual(['demo']);
});

async function fakeSite(read: (url: URL, response: ServerResponse) => unknown) {
  const calls: URL[] = [];
  const server = createServer((req, res) => {
    const url = new URL(req.url!, 'http://localhost');
    calls.push(url);
    const body = read(url, res);
    res.writeHead(body ? res.statusCode : 503, { 'content-type': 'application/json' }).end(JSON.stringify(body));
  });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { calls, base: 'http://127.0.0.1:' + (server.address() as AddressInfo).port };
}
afterEach(async () => {
  clearModelContextLengthCache();
  await Promise.all(servers.splice(0).map((server) => new Promise<void>((resolve) => server.close(() => resolve()))));
});

describe('模型列表分页', () => {
  it.each([
    [new OpenAiAdapter(), 'after'], [new ClaudeAdapter(), 'after_id'],
    [new NewApiAdapter(), 'after'], [new Sub2ApiAdapter(), 'after'],
  ] as const)('使用 $1 完整读取两页后更新上下文缓存', async (adapter, cursor) => {
    const { base, calls } = await fakeSite((url) => url.searchParams.get(cursor) === 'id&+/?'
      ? { data: [{ id: 'm2', context_length: 200 }, { id: 'm1' }], has_more: false }
      : { data: [{ id: 'm1', context_length: 100 }], has_more: true, last_id: 'id&+/?' });
    expect(await adapter.getModels(base, 'fixture', undefined, 'test')).toEqual(['m1', 'm2']);
    expect(calls.map((url) => url.pathname)).toEqual(['/v1/models', '/v1/models']);
    expect(getModelContextLength('m1', 'test')).toBe(100);
    expect(getModelContextLength('m2', 'test')).toBe(200);
  });

  it('Gemini 每页只用请求头鉴权，去重并去掉 models/ 前缀', async () => {
    const headers: IncomingHttpHeaders[] = [];
    const { base, calls } = await fakeSite((url, response) => {
      headers.push(response.req.headers);
      return url.searchParams.has('pageToken')
        ? { models: [{ name: 'models/m2' }, { name: 'm1' }] }
        : { models: [{ name: 'models/m1' }], nextPageToken: 'next &page' };
    });
    expect(await new GeminiAdapter().getModels(base, 'fixture')).toEqual(['m1', 'm2']);
    expect(calls[1].searchParams.get('pageToken')).toBe('next &page');
    expect(calls.map((url) => url.searchParams.has('key'))).toEqual([false, false]);
    for (const page of headers) {
      expect(page['x-goog-api-key']).toBe('fixture');
      expect(page.authorization).toBeUndefined();
    }
  });

  it('Gemini 原生模型列表遇到跨源跳转时不把请求发到新地址', async () => {
    const other = await fakeSite(() => ({ models: [{ name: 'models/unexpected' }] }));
    const { base } = await fakeSite((url, response) => {
      if (url.pathname === '/v1beta/openai/models') return { data: [] };
      response.statusCode = 307;
      response.setHeader('location', other.base);
      return {};
    });
    expect(await new GeminiAdapter().getModels(base, 'fixture')).toEqual([]);
    expect(other.calls).toHaveLength(0);
  });

  it('下一页失败时不发布部分目录和缓存', async () => {
    const { base } = await fakeSite((url) => url.search ? null
      : { data: [{ id: 'm1', context_length: 500 }], has_more: true, last_id: 'm1' });
    setModelContextLengths(new Map([['m1', 42]]), 'existing');
    await expect(new OpenAiAdapter().getModels(base, 'fixture', undefined, 'existing')).rejects.toThrow();
    expect(getModelContextLength('m1', 'existing')).toBe(42);
  });

  it.each([
    [1, 503], [2, 503], [1, 200], [2, 200],
  ])('New API 第 %i 页返回 HTTP %i 和带数据的失败响应时，保留已有缓存', async (page, status) => {
    const { base, calls } = await fakeSite((url, response) => {
      if (url.pathname === '/api/user/models') return { data: ['panel-model'] };
      if (url.pathname !== '/v1/models') return null;
      if (page === 2 && !url.searchParams.has('after')) {
        return { data: [{ id: 'partial', context_length: 500 }], has_more: true, last_id: 'partial' };
      }
      response.statusCode = status;
      return { success: status !== 200, data: [{ id: 'rejected', context_length: 900 }] };
    });
    setModelContextLengths(new Map([['existing', 42]]), 'test');
    expect(await new NewApiAdapter().getModels(base, 'session=fixture', 1, 'test')).toEqual(['panel-model']);
    expect(calls.some((url) => url.searchParams.has('after'))).toBe(page === 2);
    expect([...getAllModelContextLengths('test')]).toEqual([['existing', 42]]);
  });

  it.each([
    [200, ['rejected']], [503, { rejected: true }],
  ] as const)('New API 面板与会话回退均失败时报告获取失败，HTTP %i', async (status, data) => {
    const { base } = await fakeSite((url, response) => {
      if (url.pathname === '/api/user/self') return { success: true, data: { id: 1 } };
      if (url.pathname !== '/api/user/models') return null;
      response.statusCode = status;
      return { success: status !== 200, message: 'private detail', data };
    });
    await expect(new NewApiAdapter().getModels(base, 'session=fixture', 1)).rejects.toThrow(/^模型获取失败$/);
  });

  it.each([200, 503])('New API 站点级令牌仅请求面板，HTTP %i 的失败不被当成空目录', async (status) => {
    const { base, calls } = await fakeSite((_url, response) => {
      response.statusCode = status;
      return { success: status !== 200, message: 'private detail', data: ['rejected'] };
    });
    await expect(new NewApiAdapter().getModels(base, accessToken)).rejects.toThrow(/^模型获取失败$/);
    expect(calls.map((url) => url.pathname)).toEqual(['/api/user/models']);
  });

  it('New API 面板直连失败后仍接受有效的会话备用结果', async () => {
    const { base } = await fakeSite((url, response) => {
      if (url.pathname !== '/api/user/models') return null;
      if (response.req.headers.cookie) return { data: { 'session-model': true } };
      return { success: false, data: ['rejected'] };
    });
    expect(await new NewApiAdapter().getModels(base, 'session=fixture', 1)).toEqual(['session-model']);
  });

  it('New API 翻页中断且其他路径失败，既不返回部分目录也不覆盖缓存', async () => {
    const { base } = await fakeSite((url) => {
      if (url.pathname === '/api/user/self') return { success: true, data: { id: 1 } };
      if (url.pathname === '/v1/models' && !url.searchParams.has('after')) {
        return { data: [{ id: 'partial', context_length: 500 }], has_more: true, last_id: 'partial' };
      }
      return { success: false, message: 'private detail', data: [{ id: 'rejected', context_length: 900 }] };
    });
    setModelContextLengths(new Map([['existing', 42]]), 'test');
    await expect(new NewApiAdapter().getModels(base, 'session=fixture', 1, 'test')).rejects.toThrow(/^模型获取失败$/);
    expect([...getAllModelContextLengths('test')]).toEqual([['existing', 42]]);
  });

  it.each(['access-token', 'panel', 'cookie', 'openai'] as const)('New API 的 %s 路径成功返回空目录，保留空列表语义', async (path) => {
    const { base } = await fakeSite((url, response) => {
      if (url.pathname === '/api/user/self') return { success: true, data: { id: 1 } };
      if (url.pathname === '/v1/models' && path === 'openai' && response.req.headers.cookie) return { data: [] };
      if (url.pathname === '/api/user/models') {
        if (path === 'access-token') return { success: true, data: [] };
        if (path === 'panel' && !response.req.headers.cookie) return { data: {} };
        if (path === 'cookie' && response.req.headers.cookie) return { data: [] };
      }
      return { success: false, data: ['rejected'] };
    });
    expect(await new NewApiAdapter().getModels(base, path === 'access-token' ? accessToken : 'session=fixture', 1)).toEqual([]);
  });

  it('New API 身份校验中模型探测失败仍可识别有效的面板会话', async () => {
    const { base } = await fakeSite((url) => {
      if (url.pathname === '/api/user/self') return { success: true, data: { id: 1, username: 'fixture', quota: 10 } };
      if (url.pathname === '/api/token/') return { success: true, data: [] };
      if (url.pathname === '/api/status') return { success: true, data: { quota_per_unit: 500_000 } };
      return { success: false, data: [{ id: 'rejected' }] };
    });
    expect(await new NewApiAdapter().verifyToken(base, 'fixture', 1)).toMatchObject({
      tokenType: 'session', userInfo: { username: 'fixture' },
    });
  });

  it('原生模型目录即使有数组，也在首个失败信号时停止翻页', async () => {
    const read = vi.fn(async () => ({ models: [{ name: 'unexpected' }] }));
    const payload = { success: false, models: [{ name: 'rejected' }], nextPageToken: 'cursor' };
    await expect(collectModelPages('https://models.example.test/v1/models', payload, 'pageToken', read)).rejects.toThrow();
    expect(read).not.toHaveBeenCalled();
  });

  it('拒绝无进度游标，不发第三次请求', async () => {
    const payload = { data: [{ id: 'm1' }], has_more: true, last_id: 'm1' };
    const read = vi.fn(async () => payload);
    await expect(collectModelPages('https://models.example.test/v1/models', payload, 'after', read)).rejects.toThrow('未前进');
    expect(read).toHaveBeenCalledTimes(1);
  });

  it('自建 Codex 可用 Key 发现模型，内置宿主不走普通验证', async () => {
    const { base, calls } = await fakeSite(() => ({ models: [{ slug: 'm1' }] }));
    const adapter = new CodexAdapter();
    expect(await adapter.getModels(base, 'fixture')).toEqual(['m1']);
    expect(await adapter.getModels(base + '/backend-api/codex', 'fixture')).toEqual(['m1']);
    expect(await adapter.getModels('https://chatgpt.com/backend-api/codex', 'fixture')).toEqual([]);
    expect(calls.map((url) => url.pathname)).toEqual(['/v1/models', '/backend-api/codex/models']);
    expect(calls[0].search).toBe('');
    expect(calls[1].searchParams.getAll('client_version')).toEqual([CODEX_CLIENT_VERSION]);
  });
});
