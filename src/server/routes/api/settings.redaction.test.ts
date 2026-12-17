import Fastify, { type FastifyInstance } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { mkdtempSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { resetRequestRateLimitStore } from '../../middleware/requestRateLimit.js';
import { defaultRedactionSettings } from '../../shared/redaction/index.js';

type DbModule = typeof import('../../db/index.js');

describe('privacy masking settings (settings row, per-kind actions, allow list)', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];
  let config: (typeof import('../../config.js'))['config'];
  let dataDir = '';

  beforeAll(async () => {
    dataDir = mkdtempSync(join(tmpdir(), 'metapi-settings-redaction-'));
    process.env.DATA_DIR = dataDir;

    await import('../../db/migrate.js');
    const dbModule = await import('../../db/index.js');
    const routesModule = await import('./settings.js');
    const configModule = await import('../../config.js');
    db = dbModule.db;
    schema = dbModule.schema;
    config = configModule.config;

    app = Fastify();
    await app.register(routesModule.settingsRoutes);
  });

  beforeEach(async () => {
    resetRequestRateLimitStore();
    await db.delete(schema.settings).run();
    config.redaction = defaultRedactionSettings();
  });

  afterAll(async () => {
    await app.close();
    delete process.env.DATA_DIR;
  });

  it('defaults to masking off', async () => {
    const res = await app.inject({ method: 'GET', url: '/api/settings/runtime' });
    expect(res.statusCode).toBe(200);
    expect(res.json().redaction).toEqual(defaultRedactionSettings());
  });

  it('persists normalized settings and returns them on GET', async () => {
    const put = await app.inject({
      method: 'PUT',
      url: '/api/settings/runtime',
      payload: {
        redaction: {
          enabled: true,
          redact: true,
          redactPersonal: true,
          redactKinds: { ssn: true, ip: false, bogus: true },
          redactWords: [' Nightjar ', 'Nightjar', ''],
          redactWordsAnyCase: true,
          redactRules: [{ kind: 'ticket ', prefix: 'ACME-' }, { kind: 'KEY', regex: '(' }],
          redactActions: { EMAIL: 'Warn' },
          redactAllow: [' sk-proj-abcdefghijklmnop ', 'SK-PROJ-ABCDEFGHIJKLMNOP'],
          redactShape: true,
        },
      },
    });
    expect(put.statusCode).toBe(400);
    expect(String(put.json().message)).toContain("doesn't work");

    const ok = await app.inject({
      method: 'PUT',
      url: '/api/settings/runtime',
      payload: {
        redaction: {
          enabled: true,
          redact: true,
          redactPersonal: true,
          redactKinds: { ssn: true, ip: false, bogus: true },
          redactWords: [' Nightjar ', 'Nightjar', ''],
          redactWordsAnyCase: true,
          redactRules: [{ kind: 'ticket ', prefix: 'ACME-' }],
          redactActions: { EMAIL: 'Warn' },
          redactAllow: [' sk-proj-abcdefghijklmnop ', 'SK-PROJ-ABCDEFGHIJKLMNOP'],
          redactShape: true,
        },
      },
    });
    expect(ok.statusCode).toBe(200);
    expect(ok.json().redaction).toEqual({
      enabled: true,
      redact: true,
      redactPersonal: true,
      redactKinds: { ssn: true, ip: false },
      redactWords: ['Nightjar'],
      redactWordsAnyCase: true,
      redactRules: [{ kind: 'TICKET', prefix: 'ACME-', regex: '' }],
      redactActions: { EMAIL: 'warn' },
      redactAllow: ['sk-proj-abcdefghijklmnop'],
      redactShape: true,
    });

    const get = await app.inject({ method: 'GET', url: '/api/settings/runtime' });
    expect(get.json().redaction.redact).toBe(true);
    expect(get.json().redaction.redactRules).toEqual([{ kind: 'TICKET', prefix: 'ACME-', regex: '' }]);
  });

  it('rejects an unknown action, a lowercase kind, a bad allow entry and too many rules', async () => {
    const cases: Array<[Record<string, unknown>, RegExp]> = [
      [{ redactActions: { EMAIL: 'drop' } }, /mask, warn or block/],
      [{ redactActions: { email: 'warn' } }, /isn't a kind/],
      [{ redactAllow: ['x'.repeat(257)] }, /at most 256/],
      [{ redactAllow: Array.from({ length: 201 }, (_, i) => `v${i}`) }, /at most 200/],
      [{ redactRules: Array.from({ length: 33 }, (_, i) => ({ kind: `K${i}`, prefix: `pre${i}_` })) }, /at most 32/],
      [{ redactRules: [{ kind: 'X', prefix: 'ab' }] }, /prefix is 3 to 64/],
      [{ redactRules: [{ kind: 'X', prefix: 'a', regex: 'b' }] }, /not both/],
      [{ redactRules: [{ kind: 'X', regex: 'a*' }] }, /matches nothing/],
    ];
    for (const [redaction, message] of cases) {
      const res = await app.inject({ method: 'PUT', url: '/api/settings/runtime', payload: { redaction } });
      expect(res.statusCode, JSON.stringify(redaction)).toBe(400);
      expect(String(res.json().message), JSON.stringify(redaction)).toMatch(message);
    }
  });
});

describe('privacy masking preview (try it)', () => {
  let app: FastifyInstance;
  let dataDir = '';

  beforeAll(async () => {
    dataDir = mkdtempSync(join(tmpdir(), 'metapi-redaction-preview-'));
    process.env.DATA_DIR = dataDir;
    await import('../../db/migrate.js');
    const routesModule = await import('./settings.js');
    app = Fastify();
    await app.register(routesModule.settingsRoutes);
  });

  beforeEach(() => resetRequestRateLimitStore());

  afterAll(async () => {
    await app.close();
    delete process.env.DATA_DIR;
  });

  it('previews without remembering any value', async () => {
    const key = 'sk-proj-abcdEFGH1234ijklMNOP5678qrst';
    const res = await app.inject({
      method: 'POST',
      url: '/api/settings/redaction/preview',
      payload: {
        text: `key ${key}`,
        settings: { redact: true },
      },
    });
    expect(res.statusCode).toBe(200);
    const body = res.json() as { out: string; hits: Array<{ kind: string; head: string; len: number }> };
    expect(body.out).toContain('{{API_KEY_');
    expect(body.out).not.toContain(key);
    expect(body.hits[0]).toMatchObject({ kind: 'API_KEY', head: 'sk-', len: key.length });
    expect(Object.values(body.hits[0]).some((v) => typeof v === 'string' && v === key)).toBe(false);
  });

  it('rejects a bad text payload', async () => {
    const res = await app.inject({ method: 'POST', url: '/api/settings/redaction/preview', payload: {} });
    expect(res.statusCode).toBe(400);
  });
});
