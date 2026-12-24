import '../../test-fixtures/isolatedDb.js';
import { describe, expect, it } from 'vitest';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { type AddressInfo } from 'node:net';
import { getGlobalDispatcher, MockAgent, setGlobalDispatcher } from 'undici';
import { detectPlatform, getAdapter } from './index.js';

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

describe('getAdapter platform aliases', () => {
  it('returns dedicated anyrouter adapter for anyrouter alias', () => {
    const adapter = getAdapter('anyrouter');
    expect(adapter?.platformName).toBe('anyrouter');
  });

  it('handles case-insensitive platform strings', () => {
    const adapter = getAdapter('Veloera');
    expect(adapter?.platformName).toBe('veloera');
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

  it('supports the dedicated hopscotch adapter', () => {
    expect(getAdapter('hopscotch')?.platformName).toBe('hopscotch');
  });

  it('detects anyrouter URL before generic new-api adapter', async () => {
    const result = await detectPlatform('https://anyrouter.top');
    expect(result?.adapter.platformName).toBe('anyrouter');
  });

  it('detects done-hub URL before generic adapters', async () => {
    const result = await detectPlatform('https://demo.donehub.example');
    expect(result?.adapter.platformName).toBe('done-hub');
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

  it('detects hopscotch URL via the dedicated adapter', async () => {
    const adapter = await detectPlatform('https://api.hopscotchlabs.ai');
    expect(adapter?.adapter.platformName).toBe('hopscotch');
  });

  it('does not detect Hopscotch from an unrelated URL component', async () => {
    await withHttpServer((_req, res) => { res.writeHead(404).end(); }, async (baseUrl) => {
      const result = await detectPlatform(`${baseUrl}/hopscotch`);
      expect(result?.adapter.platformName).not.toBe('hopscotch');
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

  it('prefers the Sub2API title over a remote CLIProxyAPI port', async () => {
    const origin = 'https://gateway.invalid:8317';
    const previous = getGlobalDispatcher();
    const agent = new MockAgent();
    agent.disableNetConnect();
    agent.get(origin).intercept({ path: '/', method: 'GET' }).reply(200, '<title>Sub2API</title>', {
      headers: { 'content-type': 'text/html' },
    });
    setGlobalDispatcher(agent);
    try {
      expect((await detectPlatform(origin))?.adapter.platformName).toBe('sub2api');
      agent.assertNoPendingInterceptors();
    } finally {
      setGlobalDispatcher(previous);
      await agent.close();
    }
  });

  it('detects one-hub by title under custom domain before generic new-api', async () => {
    await withHttpServer((req, res) => {
      if (req.url === '/') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end('<html><head><title>One-Hub Console</title></head><body></body></html>');
        return;
      }
      if (req.url === '/api/status') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          success: true,
          data: { system_name: 'New API' },
        }));
        return;
      }
      res.writeHead(404).end();
    }, async (baseUrl) => {
      const result = await detectPlatform(baseUrl);
      expect(result?.adapter.platformName).toBe('one-hub');
    });
  });

  it('detects done-hub by title under custom domain', async () => {
    await withHttpServer((req, res) => {
      if (req.url === '/') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end('<html><head><title>Done-Hub Panel</title></head><body></body></html>');
        return;
      }
      res.writeHead(404).end();
    }, async (baseUrl) => {
      const result = await detectPlatform(baseUrl);
      expect(result?.adapter.platformName).toBe('done-hub');
    });
  });

  it('detects veloera by title under custom domain before generic new-api', async () => {
    await withHttpServer((req, res) => {
      if (req.url === '/') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end('<html><head><title>Veloera 管理台</title></head><body></body></html>');
        return;
      }
      if (req.url === '/api/status') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          success: true,
          data: { system_name: 'new-api fork' },
        }));
        return;
      }
      res.writeHead(404).end();
    }, async (baseUrl) => {
      const result = await detectPlatform(baseUrl);
      expect(result?.adapter.platformName).toBe('veloera');
    });
  });

  it('falls back to new-api by title when api/status is unavailable', async () => {
    await withHttpServer((req, res) => {
      if (req.url === '/') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end('<html><head><title>Super-API Dashboard</title></head><body></body></html>');
        return;
      }
      res.writeHead(404).end();
    }, async (baseUrl) => {
      const result = await detectPlatform(baseUrl);
      expect(result?.adapter.platformName).toBe('new-api');
    });
  });
});
