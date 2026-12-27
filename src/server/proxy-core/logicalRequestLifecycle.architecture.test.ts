import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { isManagedProxySurface } from './logicalRequestLifecycle.js';

const serverRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');

describe('代理入口生命周期覆盖', () => {
  it('同协议响应共用一次读取、背压和取消路径，观察器不持有下游写入能力', () => {
    const read = (file: string) => readFileSync(join(serverRoot, 'proxy-core', file + '.ts'), 'utf8');
    for (const surface of ['chatSurface', 'openAiResponsesSurface', 'geminiSurface']) {
      expect(read('surfaces/' + surface)).toContain("from './originalResponseStream.js'");
    }
    const stream = read('surfaces/originalResponseStream');
    expect(stream).toContain('getRuntimeResponseReader(upstream)');
    expect(stream).toContain('createSurfaceStreamWriter(reply.raw)');
    expect(stream).toContain('await writer.waitForDrain()');
    expect(stream).toContain('reader?.cancel()');
    expect(stream).not.toMatch(/\.(?:tee|clone)\(/);
    expect(read('originalStreamObserver')).not.toMatch(/fastify|\.write\(|\.send\(|\.tee\(|\.clone\(/);
  });

  it('实际注册的转发HTTP路由均纳入统一owner，本地资源和upgrade显式排除', () => {
    const registrations = ['routes/proxy', 'proxy-core/surfaces'].flatMap((directory) =>
      readdirSync(join(serverRoot, directory)).filter((name) => name.endsWith('.ts') && !name.includes('.test.')).flatMap((name) => {
        const source = readFileSync(join(serverRoot, directory, name), 'utf8');
        return [...source.matchAll(/app\.(get|post|delete|put|patch)(?:<[^;]+?>)?\(\s*['"]([^'"]+)['"]/g)]
          .map((match) => ({ method: match[1].toUpperCase(), path: match[2] }));
      }),
    );
    const expectedLocal = new Set([
      'GET /v1/models',
      'POST /v1/files', 'GET /v1/files', 'GET /v1/files/:fileId', 'GET /v1/files/:fileId/content', 'DELETE /v1/files/:fileId',
      'GET /v1/responses', 'GET /responses', 'GET /responses/*', 'POST /v1/images/variations',
    ]);
    const exempt = registrations.filter((route) => !isManagedProxySurface(route.method, route.path));
    expect(new Set(exempt.map((route) => `${route.method} ${route.path}`))).toEqual(expectedLocal);
    const managed = registrations.filter((route) => isManagedProxySurface(route.method, route.path));
    for (const path of ['/v1/chat/completions', '/v1/messages', '/v1/completions', '/v1/responses', '/v1/embeddings', '/v1/search', '/v1/rerank', '/v1/images/generations', '/v1/images/edits', '/v1/videos', '/v1beta/models/*', '/gemini/:geminiApiVersion/models/*']) {
      expect(managed.some((route) => route.path === path), path).toBe(true);
    }
    const router = readFileSync(join(serverRoot, 'routes/proxy/router.ts'), 'utf8');
    expect(router).toContain('registerLogicalRequestLifecycle(app, getProxyAuthContext)');
    expect(router).toContain('registerProxyRequestDecompression(app, consumeDeferredProxyRequest)');
    expect(router).toContain('registerOriginalRequestCapture(conversations)');
    expect([...router.matchAll(/conversations\.register\((\w+)\)/g)].map((match) => match[1])).toEqual([
      'chatProxyRoute', 'claudeMessagesProxyRoute', 'responsesProxyRoute', 'geminiProxyRoute',
    ]);
    expect(readFileSync(join(serverRoot, 'proxy-core/surfaces/sharedSurface.ts'), 'utf8'))
      .toContain('serializeProxyRequest(');
    expect(readFileSync(join(serverRoot, 'index.ts'), 'utf8')).not.toContain('registerProxyRequestDecompression');
    expect(readFileSync(join(serverRoot, 'routes/proxy/responsesWebsocket.ts'), 'utf8'))
      .toContain('handleResponsesWebsocketConnection(app, client, request, authResult');
    const websocket = readFileSync(join(serverRoot, 'proxy-core/surfaces/responsesWebsocketSurface.ts'), 'utf8');
    expect(websocket).toContain('runWithLogicalRequest(lifecycle');
    expect(websocket).toContain('createLogicalRequestLifecycle(');
  });
});
