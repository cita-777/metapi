import '../../test-fixtures/isolatedDb.js';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { AddressInfo } from 'node:net';
import { Sub2ApiAdapter } from './sub2api.js';
import {
  clearModelContextLengthCache,
  getModelContextLength,
} from '../modelContextLengthCache.js';

describe('Sub2ApiAdapter', () => {
  let server: ReturnType<typeof createServer> | undefined;
  let baseUrl: string;
  let adapter: Sub2ApiAdapter;

  beforeEach(() => {
    adapter = new Sub2ApiAdapter();
  });

  afterEach(async () => {
    if (server) {
      const s = server;
      server = undefined;
      await new Promise<void>((resolve, reject) => {
        s.close((err?: Error) => (err ? reject(err) : resolve()));
      });
    }
  });

  function startServer(handler: (req: IncomingMessage, res: ServerResponse) => void) {
    return new Promise<void>((resolve) => {
      server = createServer(handler);
      server.listen(0, '127.0.0.1', () => {
        const addr = server!.address() as AddressInfo;
        baseUrl = `http://127.0.0.1:${addr.port}`;
        resolve();
      });
    });
  }

  it('detects sub2api from URL', async () => {
    expect(await adapter.detect('https://sub2api.example.com')).toBe(true);
    await startServer((_req, res) => res.writeHead(404).end());
    expect(await adapter.detect(baseUrl)).toBe(false);
  });

  it('detects sub2api by auth/me unauthorized envelope even without sub2api domain', async () => {
    await startServer((req, res) => {
      if (req.url === '/api/v1/auth/me') {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          code: 'UNAUTHORIZED',
          message: 'Authorization header is required',
        }));
        return;
      }
      if (req.url === '/v1/models') {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          code: 'API_KEY_REQUIRED',
          message: 'API key is required',
        }));
        return;
      }
      res.writeHead(404).end();
    });

    expect(await adapter.detect(baseUrl)).toBe(true);
  });

  it.each(['models', 'title'])('detects a versioned deployment base using its %s response', async (signal) => {
    await startServer((req, res) => {
      if (signal === 'models' && req.url === '/v1/v1/models') {
        res.writeHead(401, { 'Content-Type': 'application/json' }).end(JSON.stringify({ code: 'API_KEY_REQUIRED' }));
      } else if (signal === 'title' && req.url === '/v1/') {
        res.writeHead(200, { 'Content-Type': 'text/html' }).end('<title>Sub2API Console</title>');
      } else {
        res.writeHead(404).end();
      }
    });

    expect(await adapter.detectPrimaryUrl(`${baseUrl}/v1`)).toBe(`${baseUrl}/v1`);
  });

  it('does not mis-detect generic json 401 responses', async () => {
    await startServer((req, res) => {
      if (req.url === '/api/v1/auth/me' || req.url === '/v1/models') {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'unauthorized' }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html><head><title>Not Sub2</title></head><body></body></html>');
    });

    expect(await adapter.detect(baseUrl)).toBe(false);
  });

  it('returns unsupported for checkin', async () => {
    const result = await adapter.checkin('http://localhost', 'token');
    expect(result.success).toBe(false);
    expect(result.message).toContain('不支持签到');
  });

  it('fetches balance from /api/v1/auth/me', async () => {
    await startServer((req, res) => {
      if (req.url === '/api/v1/auth/me') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          code: 0,
          message: 'success',
          data: { id: 1, username: 'testuser', email: 'test@example.com', balance: 12.5 },
        }));
        return;
      }
      res.writeHead(404).end();
    });

    const balance = await adapter.getBalance(baseUrl, 'jwt-token');
    expect(balance.balance).toBeGreaterThan(0);
    expect(balance.used).toBe(0);
  });

  it('includes subscription summary from /api/v1/subscriptions/summary when available', async () => {
    await startServer((req, res) => {
      if (req.url === '/api/v1/auth/me') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          code: 0,
          message: 'success',
          data: { id: 1, username: 'testuser', email: 'test@example.com', balance: 12.5 },
        }));
        return;
      }
      if (req.url === '/api/v1/subscriptions/summary') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          code: 0,
          message: 'success',
          data: {
            active_count: 1,
            total_used_usd: 3.75,
            subscriptions: [
              {
                id: 3,
                group_name: 'Pro',
                status: 'active',
                expires_at: '2026-04-01T00:00:00Z',
                monthly_used_usd: 3.75,
                monthly_limit_usd: 20,
              },
            ],
          },
        }));
        return;
      }
      res.writeHead(404).end();
    });

    const balance = await adapter.getBalance(baseUrl, 'jwt-token');
    expect(balance.subscriptionSummary).toEqual({
      activeCount: 1,
      totalUsedUsd: 3.75,
      subscriptions: [
        {
          id: 3,
          groupName: 'Pro',
          status: 'active',
          expiresAt: '2026-04-01T00:00:00.000Z',
          monthlyUsedUsd: 3.75,
          monthlyLimitUsd: 20,
        },
      ],
    });
  });

  it('falls back to active subscriptions when summary endpoint is unavailable', async () => {
    await startServer((req, res) => {
      if (req.url === '/api/v1/auth/me') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          code: 0,
          message: 'success',
          data: { id: 1, username: 'testuser', email: 'test@example.com', balance: 12.5 },
        }));
        return;
      }
      if (req.url === '/api/v1/subscriptions/summary') {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ code: 404, message: 'not found' }));
        return;
      }
      if (req.url === '/api/v1/subscriptions/active') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          code: 0,
          message: 'success',
          data: [
            {
              id: 9,
              group_name: 'Fallback',
              expires_at: '2026-05-01T00:00:00Z',
              monthly_used_usd: 2.5,
              monthly_limit_usd: 15,
            },
          ],
        }));
        return;
      }
      res.writeHead(404).end();
    });

    const balance = await adapter.getBalance(baseUrl, 'jwt-token');
    expect(balance.subscriptionSummary).toEqual({
      activeCount: 1,
      totalUsedUsd: 2.5,
      subscriptions: [
        {
          id: 9,
          groupName: 'Fallback',
          expiresAt: '2026-05-01T00:00:00.000Z',
          monthlyUsedUsd: 2.5,
          monthlyLimitUsd: 15,
        },
      ],
    });
  });

  it('fetches user info from /api/v1/auth/me', async () => {
    await startServer((req, res) => {
      if (req.url === '/api/v1/auth/me') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          code: 0,
          message: 'success',
          data: { id: 1, username: 'testuser', email: 'test@example.com', balance: 5.0 },
        }));
        return;
      }
      res.writeHead(404).end();
    });

    const userInfo = await adapter.getUserInfo(baseUrl, 'jwt-token');
    expect(userInfo).not.toBeNull();
    expect(userInfo!.username).toBe('testuser');
  });

  it('falls back to email local part when username is empty', async () => {
    await startServer((req, res) => {
      if (req.url === '/api/v1/auth/me') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          code: 0,
          message: 'success',
          data: { id: 1, username: '', email: 'alice@example.com', balance: 0 },
        }));
        return;
      }
      res.writeHead(404).end();
    });

    const userInfo = await adapter.getUserInfo(baseUrl, 'jwt-token');
    expect(userInfo!.username).toBe('alice');
  });

  it('fetches models via /v1/models', async () => {
    await startServer((req, res) => {
      if (req.url === '/v1/models') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          data: [{ id: 'gpt-4o' }, { id: 'claude-3-opus' }],
        }));
        return;
      }
      res.writeHead(404).end();
    });

    const models = await adapter.getModels(baseUrl, 'jwt-token');
    expect(models).toEqual(['gpt-4o', 'claude-3-opus']);
  });

  it.each([
    ['/v1', '/v1/models'],
    ['/v1', '/v1/v1/models'],
    ['/panel/v1', '/panel/v1/v1/models'],
  ])('discovers models from %s via %s with an API key', async (enteredPath, modelPath) => {
    const requests: Array<string | undefined> = [];
    await startServer((req, res) => {
      requests.push(req.url);
      if (req.url === modelPath && req.headers.authorization === 'Bearer test-model-key') {
        res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify({
          data: [{ id: 'gpt-4o' }],
        }));
        return;
      }
      res.writeHead(404).end();
    });

    expect(await adapter.getModels(`${baseUrl}${enteredPath}`, 'test-model-key')).toEqual(['gpt-4o']);
    const directPath = `${enteredPath}/models`;
    expect(requests).toEqual(modelPath === directPath ? [directPath] : [directPath, modelPath]);
  });

  it('caches context lengths from model discovery under the provided scope', async () => {
    clearModelContextLengthCache();
    await startServer((req, res) => {
      if (req.url === '/v1/models') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          data: [{ id: 'gpt-4o', context_length: 128000 }],
        }));
        return;
      }
      res.writeHead(404).end();
    });

    const scope = 'account:sub2api-context-test';
    await adapter.getModels(baseUrl, 'jwt-token', undefined, scope);

    expect(getModelContextLength('gpt-4o', scope)).toBe(128000);
  });

  it('fetches gemini models via /v1beta/models when ai base url already targets gemini endpoint', async () => {
    await startServer((req, res) => {
      if (req.url === '/v1beta/models') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          models: [
            { name: 'models/gemini-2.5-flash' },
            { name: 'models/gemini-2.5-pro' },
          ],
        }));
        return;
      }
      res.writeHead(404).end();
    });

    const models = await adapter.getModels(`${baseUrl}/v1beta`, 'gemini-key');
    expect(models).toEqual(['gemini-2.5-flash', 'gemini-2.5-pro']);
  });

  it('falls back to /v1beta/models when openai-compatible model endpoints are unavailable', async () => {
    await startServer((req, res) => {
      if (req.url === '/v1/models' || req.url === '/api/v1/models') {
        res.writeHead(404).end();
        return;
      }
      if (req.url === '/v1beta/models') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          models: [
            { name: 'models/gemini-2.5-flash-lite' },
            { name: 'models/gemini-3-pro-preview' },
          ],
        }));
        return;
      }
      res.writeHead(404).end();
    });

    const models = await adapter.getModels(baseUrl, 'gemini-key');
    expect(models).toEqual(['gemini-2.5-flash-lite', 'gemini-3-pro-preview']);
  });

  it('uses the api/v1 model endpoint directly when the ai base already includes /api/v1', async () => {
    await startServer((req, res) => {
      if (req.url === '/api/v1/models') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          data: [{ id: 'gpt-4o-mini' }, { id: 'claude-3-5-sonnet' }],
        }));
        return;
      }
      res.writeHead(404).end();
    });

    const models = await adapter.getModels(`${baseUrl}/api/v1`, 'jwt-token');
    expect(models).toEqual(['gpt-4o-mini', 'claude-3-5-sonnet']);
  });

  it('fetches models via api key discovered from /api/v1/keys when JWT cannot call /v1/models directly', async () => {
    await startServer((req, res) => {
      const auth = req.headers.authorization || '';
      if (req.url === '/v1/models' && auth === 'Bearer jwt-token') {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          code: 'API_KEY_REQUIRED',
          message: 'API key is required',
        }));
        return;
      }
      if (req.url === '/api/v1/keys?page=1&page_size=100' && auth === 'Bearer jwt-token') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          code: 0,
          message: 'success',
          data: {
            items: [
              { id: 1, key: 'sk-sub2-active', name: 'default', status: 'active' },
              { id: 2, key: 'sk-sub2-disabled', name: 'old', status: 'inactive' },
            ],
          },
        }));
        return;
      }
      if (req.url === '/v1/models' && auth === 'Bearer sk-sub2-active') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          object: 'list',
          data: [{ id: 'gpt-4o-mini' }, { id: 'claude-3-5-sonnet' }],
        }));
        return;
      }
      res.writeHead(404).end();
    });

    const models = await adapter.getModels(baseUrl, 'jwt-token');
    expect(models).toEqual(['gpt-4o-mini', 'claude-3-5-sonnet']);
  });

  it.each([
    ['/v1', '/v1/api/v1/keys', '/v1/v1/models'],
    ['/panel/v1', '/panel/v1/api/v1/keys', '/panel/v1/v1/models'],
    ['/v1', '/api/v1/keys', '/v1/models'],
  ])('discovers models from %s with a session JWT via %s', async (enteredPath, keysPath, modelPath) => {
    const keyRequests: string[] = [];
    await startServer((req, res) => {
      if (req.headers.authorization === 'Bearer test-session' && req.url?.includes('keys?')) {
        keyRequests.push(req.url);
        if (req.url === `${keysPath}?page=1&page_size=100`) {
          res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify({
            code: 0,
            data: { items: [{ id: 1, key: 'test-model-key', name: 'default', status: 'active' }] },
          }));
          return;
        }
      }
      if (req.url === modelPath && req.headers.authorization === 'Bearer test-model-key') {
        res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify({
          data: [{ id: 'gpt-4o' }],
        }));
        return;
      }
      res.writeHead(404).end();
    });

    expect(await adapter.getModels(`${baseUrl}${enteredPath}`, 'test-session')).toEqual(['gpt-4o']);
    const query = '?page=1&page_size=100';
    const enteredKeysPath = `${enteredPath}/api/v1/keys`;
    expect(keyRequests).toEqual(keysPath === enteredKeysPath
      ? [`${keysPath}${query}`]
      : [`${enteredKeysPath}${query}`, `${enteredPath}/api/v1/api-keys${query}`, `${keysPath}${query}`]);
  });

  it('does not retry key discovery when the entered and management bases are identical', async () => {
    const keyRequests: string[] = [];
    await startServer((req, res) => {
      if (req.url?.includes('keys?')) keyRequests.push(req.url);
      res.writeHead(404).end();
    });

    expect(await adapter.getModels(baseUrl, 'test-session')).toEqual([]);
    expect(keyRequests).toEqual([
      '/api/v1/keys?page=1&page_size=100',
      '/api/v1/api-keys?page=1&page_size=100',
    ]);
  });

  it('discovers an api key for gemini /v1beta/models when session JWT cannot call the endpoint directly', async () => {
    await startServer((req, res) => {
      const auth = req.headers.authorization || '';
      if (req.url === '/v1beta/models' && auth === 'Bearer jwt-token') {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          error: {
            code: 401,
            message: 'API key is required',
            status: 'UNAUTHENTICATED',
          },
        }));
        return;
      }
      if (req.url === '/api/v1/keys?page=1&page_size=100' && auth === 'Bearer jwt-token') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          code: 0,
          message: 'success',
          data: {
            items: [
              { id: 1, key: 'sk-sub2-gemini', name: 'gemini', status: 'active' },
            ],
          },
        }));
        return;
      }
      if (req.url === '/v1beta/models' && auth === 'Bearer sk-sub2-gemini') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          models: [
            { name: 'models/gemini-2.5-flash' },
            { name: 'models/gemini-3.1-pro-preview' },
          ],
        }));
        return;
      }
      res.writeHead(404).end();
    });

    const models = await adapter.getModels(`${baseUrl}/v1beta`, 'jwt-token');
    expect(models).toEqual(['gemini-2.5-flash', 'gemini-3.1-pro-preview']);
  });

  it('strips a bare antigravity suffix before listing api keys for jwt fallback', async () => {
    await startServer((req, res) => {
      const auth = req.headers.authorization || '';
      if (req.url === '/antigravity/v1beta/models' && auth === 'Bearer jwt-token') {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          error: {
            code: 401,
            message: 'API key is required',
            status: 'UNAUTHENTICATED',
          },
        }));
        return;
      }
      if (req.url === '/api/v1/keys?page=1&page_size=100' && auth === 'Bearer jwt-token') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          code: 0,
          message: 'success',
          data: {
            items: [
              { id: 1, key: 'sk-sub2-antigravity', name: 'gemini', status: 'active' },
            ],
          },
        }));
        return;
      }
      if (req.url === '/antigravity/v1beta/models' && auth === 'Bearer sk-sub2-antigravity') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          models: [
            { name: 'models/gemini-2.5-flash' },
            { name: 'models/gemini-2.5-pro' },
          ],
        }));
        return;
      }
      res.writeHead(404).end();
    });

    const models = await adapter.getModels(`${baseUrl}/antigravity`, 'jwt-token');
    expect(models).toEqual(['gemini-2.5-flash', 'gemini-2.5-pro']);
  });

  it('handles non-zero code as error in /api/v1/auth/me', async () => {
    await startServer((req, res) => {
      if (req.url === '/api/v1/auth/me') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          code: 401,
          message: 'token expired',
          data: null,
        }));
        return;
      }
      res.writeHead(404).end();
    });

    await expect(adapter.getBalance(baseUrl, 'expired-token')).rejects.toThrow();
  });

  it('accepts a successful access-only login session', async () => {
    await startServer((req, res) => {
      if (req.method !== 'POST') { res.writeHead(404).end(); return; }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ code: 0, data: { access_token: 'access-only', user: { id: 42, email: 'alice@example.com' } } }));
    });
    expect(await adapter.login(baseUrl, 'alice@example.com', 'secret')).toMatchObject({ success: true, accessToken: 'access-only' });
  });

  it('logs in with email and password and returns the refresh token', async () => {
    let loginBody: unknown;
    await startServer((req, res) => {
      if (req.method !== 'POST' || req.url !== '/api/v1/auth/login') {
        res.writeHead(404).end();
        return;
      }
      const chunks: Buffer[] = [];
      req.on('data', (chunk: Buffer) => chunks.push(Buffer.from(chunk)));
      req.on('end', () => {
        loginBody = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          code: 0,
          message: 'success',
          data: {
            access_token: 'jwt-token',
            refresh_token: 'rt-1',
            expires_in: 3600,
            user: { id: 42, username: 'alice', email: 'alice@example.com' },
          },
        }));
      });
    });

    const result = await adapter.login(baseUrl, 'alice@example.com', 'secret');

    expect(loginBody).toEqual({ email: 'alice@example.com', password: 'secret' });
    expect(result.success).toBe(true);
    expect(result.accessToken).toBe('jwt-token');
    expect(result.refreshToken).toBe('rt-1');
    expect(result.username).toBe('alice');
    expect(result.platformUserId).toBe(42);
    expect(result.tokenExpiresAt).toBeGreaterThan(Date.now());
  });

  it('fills the missing user id from /api/v1/auth/me after login', async () => {
    await startServer((req, res) => {
      if (req.method === 'POST' && req.url === '/api/v1/auth/login') {
        req.resume();
        req.on('end', () => {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({
            code: 0,
            message: 'success',
            data: { access_token: 'jwt-token', refresh_token: 'rt-1' },
          }));
        });
        return;
      }
      if (req.url === '/api/v1/auth/me') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          code: 0,
          message: 'success',
          data: { id: 7, username: 'bob', email: 'bob@example.com', balance: 1 },
        }));
        return;
      }
      res.writeHead(404).end();
    });

    const result = await adapter.login(baseUrl, 'bob@example.com', 'secret');

    expect(result.success).toBe(true);
    expect(result.platformUserId).toBe(7);
    expect(result.username).toBe('bob');
  });

  it('reports invalid credentials from the login endpoint', async () => {
    await startServer((req, res) => {
      if (req.method === 'POST' && req.url === '/api/v1/auth/login') {
        req.resume();
        req.on('end', () => {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({
            code: 401,
            message: 'invalid email or password',
            reason: 'INVALID_CREDENTIALS',
          }));
        });
        return;
      }
      res.writeHead(404).end();
    });

    const result = await adapter.login(baseUrl, 'alice@example.com', 'wrong');

    expect(result.success).toBe(false);
    expect(result.message).toContain('邮箱或密码不正确');
    expect(result.message).toContain('INVALID_CREDENTIALS');
  });

  it('explains the TOTP challenge instead of reporting a bad password', async () => {
    await startServer((req, res) => {
      if (req.method === 'POST' && req.url === '/api/v1/auth/login') {
        req.resume();
        req.on('end', () => {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({
            code: 0,
            message: 'success',
            data: { requires_2fa: true, temp_token: 'tmp', user_email_masked: 'a***@example.com' },
          }));
        });
        return;
      }
      res.writeHead(404).end();
    });

    const result = await adapter.login(baseUrl, 'alice@example.com', 'secret');

    expect(result.success).toBe(false);
    expect(result.message).toContain('两步验证');
  });

  it('验证带 Bearer 前缀的会话时只读一次资料，同时取得身份和余额', async () => {
    let profileRequests = 0;
    await startServer((req, res) => {
      if (req.url === '/api/v1/auth/me') {
        profileRequests++;
        const auth = req.headers.authorization || '';
        if (auth !== 'Bearer jwt-token') {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ code: 401, message: 'unauthorized' }));
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          code: 0,
          message: 'success',
          data: { id: 1, username: 'testuser', email: 'test@example.com', balance: 5.0 },
        }));
        return;
      }
      res.writeHead(404).end();
    });

    const result = await adapter.verifyToken(baseUrl, 'Bearer jwt-token');
    expect(result.tokenType).toBe('session');
    expect(result.userInfo?.username).toBe('testuser');
    expect(result.balance?.balance).toBe(5);
    expect(profileRequests).toBe(1);
  });

  it('lists api keys when access token includes Bearer prefix', async () => {
    await startServer((req, res) => {
      if (req.url === '/api/v1/keys?page=1&page_size=100') {
        const auth = req.headers.authorization || '';
        if (auth !== 'Bearer jwt-token') {
          res.writeHead(401, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ code: 401, message: 'unauthorized' }));
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          code: 0,
          message: 'success',
          data: {
            items: [
              { id: 11, key: 'sk-active', name: 'default', status: 'active' },
            ],
          },
        }));
        return;
      }
      res.writeHead(404).end();
    });

    const tokens = await adapter.getApiTokens(baseUrl, 'Bearer jwt-token');
    expect(tokens).toEqual([{ key: 'sk-active', name: 'default', enabled: true }]);
  });

  it('lists api keys from /api/v1/keys and picks active key as default api token', async () => {
    await startServer((req, res) => {
      if (req.url === '/api/v1/keys?page=1&page_size=100') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          code: 0,
          message: 'success',
          data: {
            items: [
              { id: 10, key: 'sk-disabled', name: 'old', status: 'inactive' },
              { id: 11, key: 'sk-active', name: 'default', status: 'active' },
            ],
          },
        }));
        return;
      }
      res.writeHead(404).end();
    });

    const tokens = await adapter.getApiTokens(baseUrl, 'jwt-token');
    expect(tokens).toEqual([
      { key: 'sk-disabled', name: 'old', enabled: false },
      { key: 'sk-active', name: 'default', enabled: true },
    ]);
    expect(await adapter.getApiToken(baseUrl, 'jwt-token')).toBe('sk-active');
  });

  it('缺失或空白状态保留默认可用行为，但不作为恢复失效令牌的依据', async () => {
    await startServer((_req, res) => {
      res.end(JSON.stringify({ code: 0, data: { items: [
        { id: 1, key: 'first' }, { id: 2, key: 'second', status: ' ' }, { id: 3, key: 'third', status: 'active' },
      ] } }));
    });
    const items = await adapter.getApiTokens(baseUrl, 'fixture');
    expect(items.map((item) => [item.enabled, item.availabilityInferred])).toEqual([[true, true], [true, true], [true, undefined]]);
  });

  it('分组接口返回错误码时忽略随附的数据，使用下一个可用接口', async () => {
    await startServer((req, res) => {
      if (req.url === '/api/v1/groups/available') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ code: 1, message: 'unavailable', data: [{ id: 99 }] }));
        return;
      }
      if (req.url === '/api/v1/groups?page=1&page_size=100') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          code: 0,
          message: 'success',
          data: {
            items: [
              { id: 1, name: 'default' },
              { id: 2, name: 'vip' },
            ],
          },
        }));
        return;
      }
      res.writeHead(404).end();
    });

    const groups = await adapter.getUserGroups(baseUrl, 'jwt-token');
    expect(groups).toEqual(['1', '2']);
  });

  it('fetches user groups from /api/v1/groups/available', async () => {
    await startServer((req, res) => {
      if (req.url === '/api/v1/groups/available') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          code: 0,
          message: 'success',
          data: [
            { id: 5, name: 'basic' },
            { id: 6, name: 'pro' },
          ],
        }));
        return;
      }
      res.writeHead(404).end();
    });

    const groups = await adapter.getUserGroups(baseUrl, 'jwt-token');
    expect(groups).toEqual(['5', '6']);
  });

  it('falls back to infer groups from /api/v1/keys when group endpoint is unavailable', async () => {
    await startServer((req, res) => {
      if (req.url === '/api/v1/groups?page=1&page_size=100') {
        res.writeHead(404).end();
        return;
      }
      if (req.url === '/api/v1/groups') {
        res.writeHead(404).end();
        return;
      }
      if (req.url === '/api/v1/group?page=1&page_size=100') {
        res.writeHead(404).end();
        return;
      }
      if (req.url === '/api/v1/group') {
        res.writeHead(404).end();
        return;
      }
      if (req.url === '/api/v1/keys?page=1&page_size=100') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          code: 0,
          message: 'success',
          data: {
            items: [
              { id: 11, key: 'sk-1', group_id: 7, status: 'active' },
              { id: 12, key: 'sk-2', group_id: 7, status: 'inactive' },
              { id: 13, key: 'sk-3', group_id: 9, status: 'active' },
            ],
          },
        }));
        return;
      }
      res.writeHead(404).end();
    });

    const groups = await adapter.getUserGroups(baseUrl, 'jwt-token');
    expect(groups).toEqual(['7', '9']);
  });

  it('creates api key via /api/v1/keys', async () => {
    await startServer((req, res) => {
      if (req.url === '/api/v1/keys' && req.method === 'POST') {
        let rawBody = '';
        req.on('data', (chunk) => { rawBody += chunk; });
        req.on('end', () => {
          const body = JSON.parse(rawBody || '{}');
          expect(body.name).toBe('metapi-e2e');
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({
            code: 0,
            message: 'success',
            data: {
              id: 1,
              key: 'sk-created',
              name: body.name,
            },
          }));
        });
        return;
      }
      res.writeHead(404).end();
    });

    const created = await adapter.createApiToken(baseUrl, 'jwt-token', undefined, { name: 'metapi-e2e' });
    expect(created).toEqual({ key: 'sk-created' });
  });

  it.each(['断线', '异常状态', '缺少路径'])('创建令牌遇到%s，只有明确缺少路径才改用兼容端点', async (failure) => {
    const paths: string[] = [];
    await startServer((req, res) => {
      paths.push(req.url!);
      if (req.url === '/api/v1/keys') {
        if (failure === '断线') res.destroy();
        else res.writeHead(failure === '缺少路径' ? 404 : 503).end();
        return;
      }
      res.end(JSON.stringify({ code: 0, data: { key: 'sk-***' } }));
    });
    const result = adapter.createApiToken(baseUrl, 'jwt-token');
    if (failure === '缺少路径') {
      await expect(result).resolves.toBe(true);
      expect(paths).toEqual(['/api/v1/keys', '/api/v1/api-keys']);
    } else {
      await expect(result).rejects.toMatchObject({ outcome: 'unknown' });
      expect(paths).toEqual(['/api/v1/keys']);
    }
  });

  it('deletes api key by key value via /api/v1/keys/:id', async () => {
    await startServer((req, res) => {
      if (req.url === '/api/v1/keys?page=1&page_size=100') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          code: 0,
          message: 'success',
          data: {
            items: [
              { id: 31, key: 'sk-delete-me', name: 'to-delete', status: 'active' },
            ],
          },
        }));
        return;
      }
      if (req.url === '/api/v1/keys/31' && req.method === 'DELETE') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          code: 0,
          message: 'success',
          data: { id: 31 },
        }));
        return;
      }
      res.writeHead(404).end();
    });

    const deleted = await adapter.deleteApiToken(baseUrl, 'jwt-token', 'sk-delete-me');
    expect(deleted).toBe(true);
  });

  it('读取第二页并使用实际目标编号，过期或额度耗尽的凭据不参与首选', async () => {
    const calls: string[] = [];
    await startServer((req, res) => {
      calls.push(req.method + ' ' + req.url);
      const page = Number(new URL(req.url!, baseUrl).searchParams.get('page'));
      const items = page === 1 ? [
        { id: 1, key: 'first', status: 'expired', group_id: 1 },
        { id: 2, key: 'second', status: 'quota_exhausted' },
        { id: 3, key: 'third', status: 'active', expires_at: '2021-01-01T00:00:00Z' },
        { id: 4, key: 'fourth', status: 'active', quota: 4, quota_used: 4 },
      ] : [{ id: 5, key: 'target', status: 'active', group_id: 9 }];
      if (req.method === 'DELETE' && req.url === '/api/v1/keys/5') {
        res.end(JSON.stringify({ code: 0, data: { message: 'ok' } }));
      } else if (req.url?.startsWith('/api/v1/keys?')) {
        res.end(JSON.stringify({ code: 0, data: { items, page, total: 5, page_size: 4, pages: 2 } }));
      } else res.writeHead(404).end();
    });
    const keys = await adapter.getApiTokens(baseUrl, 'session');
    expect(keys.map((key) => key.enabled)).toEqual([false, false, false, false, true]);
    expect(await adapter.getApiToken(baseUrl, 'session')).toBe('target');
    expect(await adapter.getUserGroups(baseUrl, 'session')).toEqual(['1', '9']);
    calls.length = 0;
    expect(await adapter.deleteApiToken(baseUrl, 'session', 'target')).toBe(true);
    expect(calls).toEqual(['GET /api/v1/keys?page=1&page_size=100', 'GET /api/v1/keys?page=2&page_size=100', 'DELETE /api/v1/keys/5']);
  });

  it.each(['offline', 'forbidden', 'unknown', 'bad-row', 'incomplete', 'masked', 'repeated', 'empty-page'])(
    '无法确认 Key 不存在时删除失败，未发出删除请求（%s）', async (scenario) => {
      const calls: string[] = [];
      await startServer((req, res) => {
        calls.push(req.method + ' ' + req.url);
        const page = Number(new URL(req.url!, baseUrl).searchParams.get('page'));
        if (scenario === 'offline' || (page === 2 && scenario === 'incomplete')) return void res.writeHead(503).end();
        if (scenario === 'forbidden') return void res.writeHead(403).end();
        const item = { id: 7, key: scenario === 'masked' ? 'sk-***' : 'other' };
        const items = scenario === 'bad-row' ? [{ id: 7 }] : scenario === 'empty-page' ? [] : [item];
        const data = scenario === 'unknown' ? {} : { page, pages: scenario === 'masked' ? 1 : 2, items };
        res.end(JSON.stringify({ code: 0, data }));
      });
      expect(await adapter.deleteApiToken(baseUrl, 'session', 'target')).toBe(false);
      expect(calls.every((call) => call.startsWith('GET /api/v1/keys?'))).toBe(true);
      expect(calls.length).toBeLessThanOrEqual(2);
    },
  );

  it('分页面板直接返回 data 数组时也需检查外层页数，第二页失败不能确认令牌缺失', async () => {
    const calls: string[] = [];
    await startServer((req, res) => {
      calls.push(req.method + ' ' + req.url);
      if (req.url === '/api/v1/keys?page=1&page_size=100') {
        res.end(JSON.stringify({ code: 0, page: 1, page_size: 1, total: 2, pages: 2, data: [{ id: 1, key: 'other' }] }));
      } else {
        res.writeHead(503).end();
      }
    });
    expect(await adapter.deleteApiToken(baseUrl, 'session', 'target')).toBe(false);
    expect(calls).toEqual(['GET /api/v1/keys?page=1&page_size=100', 'GET /api/v1/keys?page=2&page_size=100']);
  });

  it.each(['0x10', '1e2', '1.0'])('不把非十进制整数编号 %s 重新解释为另一个编号后删除', async (id) => {
    const calls: string[] = [];
    await startServer((req, res) => {
      calls.push(req.method + ' ' + req.url);
      res.end(JSON.stringify({ code: 0, data: { items: [{ id, key: 'target' }] } }));
    });
    expect(await adapter.deleteApiToken(baseUrl, 'session', 'target')).toBe(false);
    expect(calls).toEqual(['GET /api/v1/keys?page=1&page_size=100']);
  });

  it('完整空列表允许幂等删除，全部停用或打码时无默认 Key', async () => {
    let empty = false;
    await startServer((_req, res) => {
      const items = empty ? [] : [{ id: 1, status: 'disabled', key: 'first' }, { id: 2, status: 'active', key: 'sk-***' }];
      res.end(JSON.stringify({ code: 0, data: { items, page: 1, pages: 1, total: items.length } }));
    });
    expect(await adapter.getApiToken(baseUrl, 'session')).toBeNull();
    empty = true;
    expect(await adapter.deleteApiToken(baseUrl, 'session', 'missing')).toBe(true);
  });

  it('normalizes announcements from /api/v1/announcements', async () => {
    await startServer((req, res) => {
      if (req.url === '/api/v1/announcements?page=1&page_size=100') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          code: 0,
          message: 'success',
          data: {
            items: [
              {
                id: 11,
                title: 'Maintenance',
                content: 'Window starts at 10:00',
                starts_at: '2026-03-20T10:00:00Z',
                ends_at: '2026-03-20T12:00:00Z',
                created_at: '2026-03-20T09:00:00Z',
                updated_at: '2026-03-20T09:30:00Z',
              },
              {
                id: 12,
                title: 'New model online',
                content: 'gpt-4.1 is available',
                read_at: '2026-03-20T12:05:00Z',
                created_at: '2026-03-20T12:00:00Z',
                updated_at: '2026-03-20T12:01:00Z',
              },
            ],
          },
        }));
        return;
      }
      res.writeHead(404).end();
    });

    const rows = await adapter.getSiteAnnouncements(baseUrl, 'jwt-token');

    expect(rows).toEqual([
      {
        sourceKey: 'announcement:11',
        title: 'Maintenance',
        content: 'Window starts at 10:00',
        level: 'info',
        startsAt: '2026-03-20T10:00:00Z',
        endsAt: '2026-03-20T12:00:00Z',
        upstreamCreatedAt: '2026-03-20T09:00:00Z',
        upstreamUpdatedAt: '2026-03-20T09:30:00Z',
        rawPayload: {
          id: 11,
          title: 'Maintenance',
          content: 'Window starts at 10:00',
          starts_at: '2026-03-20T10:00:00Z',
          ends_at: '2026-03-20T12:00:00Z',
          created_at: '2026-03-20T09:00:00Z',
          updated_at: '2026-03-20T09:30:00Z',
        },
      },
      {
        sourceKey: 'announcement:12',
        title: 'New model online',
        content: 'gpt-4.1 is available',
        level: 'info',
        upstreamCreatedAt: '2026-03-20T12:00:00Z',
        upstreamUpdatedAt: '2026-03-20T12:01:00Z',
        rawPayload: {
          id: 12,
          title: 'New model online',
          content: 'gpt-4.1 is available',
          read_at: '2026-03-20T12:05:00Z',
          created_at: '2026-03-20T12:00:00Z',
          updated_at: '2026-03-20T12:01:00Z',
        },
      },
    ]);
  });
});
