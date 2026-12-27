import '../../test-fixtures/isolatedDb.js';
import { describe, expect, it } from 'vitest';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { type AddressInfo } from 'node:net';
import { getGlobalDispatcher, MockAgent, setGlobalDispatcher } from 'undici';
import { getSiteInitializationPreset } from '../../../shared/siteInitializationPresets.js';
import { analyzePrimarySiteUrl } from '../../../shared/sitePrimaryUrl.js';
import { detectPlatform, getAdapter, listRegisteredPlatforms } from './index.js';

async function withHttpServer(
  handler: (req: IncomingMessage, res: ServerResponse) => void,
  run: (baseUrl: string) => Promise<void>,
) {
  // Avoid flakiness: CPA uses port 8317 by convention, and our platform detection
  // includes a fast-path for localhost:8317. Random ephemeral ports can collide.
  for (let attempt = 0; attempt < 5; attempt += 1) {
    const server = createServer(handler);
    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', () => resolve());
    });

    const { port } = server.address() as AddressInfo;
    if (port === 8317) {
      await new Promise<void>((resolve, reject) => {
        server.close((err?: Error) => (err ? reject(err) : resolve()));
      });
      continue;
    }

    const baseUrl = `http://127.0.0.1:${port}`;
    try {
      await run(baseUrl);
      return;
    } finally {
      await new Promise<void>((resolve, reject) => {
        server.close((err?: Error) => (err ? reject(err) : resolve()));
      });
    }
  }

  throw new Error('withHttpServer: unable to allocate a test port that avoids 8317');
}

it.each([
  ['minimax-openai', '/v1/models'],
  ['minimax-claude', '/anthropic/v1/models'],
  ['moonshot-openai', '/v1/models'],
  ['moonshot-intl-openai', '/v1/models'],
  ['modelscope-openai', '/v1/models'],
  ['openrouter', '/api/v1/models/user'],
  ['orcarouter-openai', '/v1/models'],
  ['infistar-openai', '/v1/models'],
  ['cheaperinference-openai', '/v1/models'],
  ['nodecode-openai', '/v1/models'],
])('%s 用保存后的站点路径读取模型列表', async (id, path) => {
  const preset = getSiteInitializationPreset(id)!;
  expect(preset.recommendedSkipModelFetch).toBe(false);
  const url = new URL(analyzePrimarySiteUrl(preset.defaultUrl!).persistedUrl);
  const requests: string[] = [];
  await withHttpServer((req, res) => {
    requests.push(`${req.method} ${req.url}`);
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({
      data: [{ id: 'fixture', architecture: { modality: 'text->text' } }],
    }));
  }, async (origin) => {
    const adapter = getAdapter(preset.platform)!;
    expect(await adapter.getModels(origin + url.pathname, 'fixture')).toEqual(['fixture']);
  });
  expect(requests).toEqual([`GET ${path}`]);
});

describe('getAdapter platform aliases', () => {
  it('旧标识与 New API 共用同一适配器', () => {
    const adapter = getAdapter('  AnyRouter  ');
    expect(adapter).toBe(getAdapter('new-api'));
  });

  it('handles case-insensitive platform strings', () => {
    const adapter = getAdapter('New-API');
    expect(adapter?.platformName).toBe('new-api');
  });

  it('returns undefined for unknown platforms', () => {
    expect(getAdapter('unknown-platform')).toBeUndefined();
  });

  it('supports canonical openai/claude/gemini adapters', () => {
    expect(getAdapter('openai')?.platformName).toBe('openai');
    expect(getAdapter('claude')?.platformName).toBe('claude');
    expect(getAdapter('gemini')?.platformName).toBe('gemini');
  });

  it('supports antigravity adapter aliases', () => {
    expect(getAdapter('antigravity')?.platformName).toBe('antigravity');
    expect(getAdapter('anti-gravity')?.platformName).toBe('antigravity');
  });

  it('supports dedicated codex adapter and aliases', () => {
    expect(getAdapter('codex')?.platformName).toBe('codex');
    expect(getAdapter('chatgpt-codex')?.platformName).toBe('codex');
  });

  it('supports the dedicated orcarouter adapter', () => {
    expect(getAdapter('orcarouter')?.platformName).toBe('orcarouter');
  });

  it('supports the dedicated cheaperinference adapter', () => {
    expect(getAdapter('cheaperinference')?.platformName).toBe('cheaperinference');
  });

  it('supports the dedicated nodecode adapter', () => {
    expect(getAdapter('nodecode')?.platformName).toBe('nodecode');
  });

  it('从旧品牌的 URL 直接识别 New API', async () => {
    const result = await detectPlatform('https://anyrouter.example.test');
    expect(result?.adapter.platformName).toBe('new-api');
  });

  it('仅注册支持的上游，不再按历史标识返回适配器', () => {
    expect(listRegisteredPlatforms().sort()).toEqual([
      'antigravity', 'cheaperinference', 'claude', 'cliproxyapi', 'codex',
      'gemini', 'new-api', 'nodecode', 'openai', 'openrouter', 'orcarouter', 'sub2api',
    ]);
    for (const name of ['One API', 'one-api', 'onehub', 'one-hub', 'done-hub', 'DoneHub', 'Veloera', 'gemini-cli']) {
      expect(getAdapter(name), name).toBeUndefined();
    }
  });

  it('detects orcarouter URL via the dedicated adapter', async () => {
    const result = await detectPlatform('https://api.orcarouter.ai');
    expect(result?.adapter.platformName).toBe('orcarouter');
  });

  it('does not detect OrcaRouter from an unrelated URL component', async () => {
    await withHttpServer((_req, res) => { res.writeHead(404).end(); }, async (baseUrl) => {
      const result = await detectPlatform(`${baseUrl}/orcarouter`);
      expect(result?.adapter.platformName).not.toBe('orcarouter');
    });
  });

  it('detects cheaperinference URL via the dedicated adapter', async () => {
    const adapter = await detectPlatform('https://api.cheaperinference.com');
    expect(adapter?.adapter.platformName).toBe('cheaperinference');
  });

  it('does not detect Cheaper Inference from an unrelated URL component', async () => {
    await withHttpServer((_req, res) => { res.writeHead(404).end(); }, async (baseUrl) => {
      const result = await detectPlatform(`${baseUrl}/cheaperinference`);
      expect(result?.adapter.platformName).not.toBe('cheaperinference');
    });
  });

  it('detects nodecode URL via the dedicated adapter', async () => {
    const adapter = await detectPlatform('https://api.nodecode.ai');
    expect(adapter?.adapter.platformName).toBe('nodecode');
  });

  it('does not detect Nodecode from an unrelated URL component', async () => {
    await withHttpServer((_req, res) => { res.writeHead(404).end(); }, async (baseUrl) => {
      const result = await detectPlatform(`${baseUrl}/nodecode`);
      expect(result?.adapter.platformName).not.toBe('nodecode');
    });
  });

  it('detects official openai/claude/gemini upstream URLs', async () => {
    const openai = await detectPlatform('https://api.openai.com');
    const claude = await detectPlatform('https://api.anthropic.com');
    const gemini = await detectPlatform('https://generativelanguage.googleapis.com');

    expect(openai?.adapter.platformName).toBe('openai');
    expect(claude?.adapter.platformName).toBe('claude');
    expect(gemini?.adapter.platformName).toBe('gemini');
  });

  it('does not reintroduce URL substring matches through adapter fallback', async () => {
    await withHttpServer((_req, res) => { res.writeHead(404).end(); }, async (baseUrl) => {
      for (const hint of [
        'api.openai.com/v1',
        'api.anthropic.com/v1',
        'generativelanguage.googleapis.com',
        'gemini.google.com',
        'cloudcode-pa.googleapis.com',
        'chatgpt.com/backend-api/codex',
        'antigravity',
        'anyrouter',
        'onehub',
        'donehub',
        'sub2api',
        'cliproxy',
        'example.invalid:8317/',
      ]) {
        expect(await detectPlatform(`${baseUrl}/?next=https://${hint}`), hint).toBeUndefined();
      }
    });
  });

  it.each([
    ['Sub2API', 'sub2api'], ['AnyRouter', 'new-api'], ['未命名面板', 'cliproxyapi'],
  ])('远端 8317 的标题 %s 识别为 %s', async (title, platform) => {
    const origin = 'https://gateway.invalid:8317';
    const previous = getGlobalDispatcher();
    const agent = new MockAgent();
    agent.disableNetConnect();
    agent.get(origin).intercept({ path: '/', method: 'GET' }).reply(200, '<title>' + title + '</title>', {
      headers: { 'content-type': 'text/html' },
    });
    setGlobalDispatcher(agent);
    try {
      expect((await detectPlatform(origin))?.adapter.platformName).toBe(platform);
      agent.assertNoPendingInterceptors();
    } finally {
      setGlobalDispatcher(previous);
      await agent.close();
    }
  });

  it('New API 标题不覆盖适配器的实际探测结果', async () => {
    await withHttpServer((req, res) => {
      if (req.url === '/') res.writeHead(200, { 'content-type': 'text/html' }).end('<title>New API</title>');
      else if (req.url === '/v0/management/openai-compatibility') res.writeHead(401, { 'x-cpa-version': 'fixture' }).end();
      else res.writeHead(404).end();
    }, async (baseUrl) => {
      expect((await detectPlatform(baseUrl))?.adapter.platformName).toBe('cliproxyapi');
    });
  });

  it.each(['One API', 'One-Hub Console', 'Done_Hub Panel', 'Veloera 管理台', 'Gemini CLI'])(
    '标题已标明 %s 时不回落到通用 New API 检测',
    async (title) => {
      const paths: string[] = [];
      await withHttpServer((req, res) => {
        paths.push(req.url ?? '');
        if (req.url === '/') {
          res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }).end(`<title>${title}</title>`);
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify({
          success: true,
          data: { system_name: 'New API' },
        }));
      }, async (baseUrl) => {
        expect(await detectPlatform(baseUrl)).toBeUndefined();
        expect(paths).toEqual(['/']);
      });
    },
  );

  it.each(['Super-API', 'AnyRouter', 'Any Router'])('从 %s 标题识别 New API', async (title) => {
    await withHttpServer((req, res) => {
      if (req.url === '/') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`<html><head><title>${title} Dashboard</title></head><body></body></html>`);
        return;
      }
      res.writeHead(404).end();
    }, async (baseUrl) => {
      const result = await detectPlatform(baseUrl);
      expect(result?.adapter.platformName).toBe('new-api');
    });
  });
});
