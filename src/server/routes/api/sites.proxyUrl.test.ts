import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import type { FastifyInstance } from 'fastify';
import { describe, expect, it, beforeAll, beforeEach } from 'vitest';

type DbModule = typeof import('../../db/index.js');

describe('sites proxy settings', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];

  async function detailOf(receipt: { json(): { id: number } }) {
    const result = await app.inject('/api/sites/' + receipt.json().id);
    expect(result.statusCode).toBe(200);
    return result.json();
  }

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const routesModule = await import('./adminHttp.js');

    app = await createRouteApp(routesModule.adminHttpRoutes);
  });

  beforeEach(async () => {
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();
  });

  it('stores proxy settings, external checkin url, and custom headers when creating a site', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: {
        name: 'proxy-site',
        url: 'https://proxy-site.example.com',
        platform: 'new-api',
        proxyUrl: 'socks5://127.0.0.1:1080',
        useSystemProxy: true,
        customHeaders: {
          'cf-access-client-id': 'site-client-id',
          'x-site-scope': 'internal',
        },
        customHeadersOverrideRequestHeaders: true,
        externalCheckinUrl: 'https://checkin.example.com/welfare',
        globalWeight: 1.5,
      },
    });

    expect(response.statusCode).toBe(201);
    expect(response.body).not.toMatch(/proxyUrl|customHeaders|site-client-id|127.0.0.1/);
    const payload = await db.select().from(schema.sites).get();
    expect(payload.proxyUrl).toBe('socks5://127.0.0.1:1080');
    expect(payload.useSystemProxy).toBe(true);
    expect(payload.customHeaders).toBe('{"cf-access-client-id":"site-client-id","x-site-scope":"internal"}');
    expect(payload.customHeadersOverrideRequestHeaders).toBe(true);
    expect(payload.externalCheckinUrl).toBe('https://checkin.example.com/welfare');
    expect(payload.globalWeight).toBe(1.5);
  });

  it('新建和修改站点时保留手动签到页的导航参数、片段和末尾斜杠', async () => {
    const externalCheckinUrl = 'https://panel.example/#/checkin';
    const created = await app.inject({
      method: 'POST', url: '/api/sites',
      payload: { name: 'panel', url: 'https://panel.example', platform: 'new-api', externalCheckinUrl },
    });
    expect(created.statusCode).toBe(201);
    expect((await detailOf(created)).externalCheckinUrl).toBe(externalCheckinUrl);

    const edited = 'https://panel.example/?lang=zh-CN#/user/checkin/';
    const patched = await app.inject({
      method: 'PATCH', url: '/api/sites/' + created.json().id,
      payload: { scope: 'ordinary', externalCheckinUrl: edited },
    });
    expect(patched.statusCode).toBe(200);
    expect((await detailOf(patched)).externalCheckinUrl).toBe(edited);
    expect((await app.inject('/api/sites')).json()[0].externalCheckinUrl).toBe(edited);
  });

  it('已有站点的签到路由能从列表和详情原样读回，其他设置的变更不改写链接', async () => {
    const externalCheckinUrl = 'https://panel.example/#/checkin';
    const { id } = await db.insert(schema.sites).values({
      name: 'legacy', url: 'https://panel.example', platform: 'new-api', externalCheckinUrl,
    }).returning().get();
    expect((await app.inject('/api/sites')).json()[0].externalCheckinUrl).toBe(externalCheckinUrl);
    const response = await app.inject({ method: 'PATCH', url: '/api/sites/' + id, payload: { scope: 'ordinary', isPinned: true } });
    expect(response.statusCode).toBe(200);
    expect((await detailOf(response)).externalCheckinUrl).toBe(externalCheckinUrl);
    expect((await db.select().from(schema.sites).get()).externalCheckinUrl).toBe(externalCheckinUrl);
  });

  it.each([
    'https://relay.example.test/checkin#private',
    'https://user:private@relay.example.test/#/checkin',
    'https://relay.example.test/#/checkin?access_token=private',
    'https://relay.example.test/checkin/sk-private',
    'https://relay.example.test/daily_sk-private',
    'https://relay.example.test/#!/checkin?tab=daily%5Fnap_private',
    'invalid-private',
  ])('历史地址含凭据或格式异常时仍能读取列表和详情，不公开或改写原链接（%#）', async (externalCheckinUrl) => {
    const url = 'https://user:private@relay.example.test/panel?key=private';
    const { id } = await db.insert(schema.sites).values({
      name: 'legacy', url, platform: 'new-api', externalCheckinUrl,
    }).returning().get();
    await db.insert(schema.siteApiEndpoints).values({ siteId: id, url: 'https://relay.example.test/v1?token=private' }).run();
    for (const path of ['/api/sites', `/api/sites/${id}`]) {
      const response = await app.inject(path);
      expect(response.statusCode).toBe(200);
      expect(response.body).not.toContain('private');
      expect(path === '/api/sites' ? response.json()[0] : response.json()).toMatchObject({
        url: 'https://relay.example.test/panel', externalCheckinUrl: null,
      });
    }
    expect(await db.select().from(schema.sites).get()).toMatchObject({ url, externalCheckinUrl });
  });

  it('returns a conflict response when the same platform and url already exist', async () => {
    const first = await app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: {
        name: 'existing-site',
        url: 'https://duplicate-site.example.com/',
        platform: 'new-api',
      },
    });
    expect(first.statusCode).toBe(201);

    const duplicate = await app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: {
        name: 'duplicate-site',
        url: 'https://duplicate-site.example.com',
        platform: 'new-api',
      },
    });

    expect(duplicate.statusCode).toBe(409);
    expect(duplicate.json()).toMatchObject({
      message: expect.stringContaining('已存在'),
      code: 'DUPLICATE_SITE',
      existingSiteId: (first.json() as { id: number }).id,
    });
  });

  it('normalizes platform before conflict checks when creating a site', async () => {
    const first = await app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: {
        name: 'existing-site',
        url: 'https://duplicate-site.example.com/',
        platform: 'new-api',
      },
    });
    expect(first.statusCode).toBe(201);

    const duplicate = await app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: {
        name: 'duplicate-site',
        url: 'https://duplicate-site.example.com',
        platform: '  new-api  ',
      },
    });

    expect(duplicate.statusCode).toBe(409);
    expect(duplicate.json().message).toContain('已存在');
  });

  it('rejects invalid useSystemProxy flag', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: {
        name: 'proxy-site',
        url: 'https://proxy-site.example.com',
        platform: 'new-api',
        useSystemProxy: 'not-a-boolean',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().code).toMatch(/^(BAD_REQUEST|INVALID_SITE)$/);
  });

  it('rejects invalid proxy url', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: {
        name: 'proxy-site',
        url: 'https://proxy-site.example.com',
        platform: 'new-api',
        proxyUrl: 'not-a-proxy',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().code).toMatch(/^(BAD_REQUEST|INVALID_SITE)$/);
  });

  it('rejects invalid site global weight', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: {
        name: 'weight-site',
        url: 'https://weight-site.example.com',
        platform: 'new-api',
        globalWeight: 0,
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().code).toMatch(/^(BAD_REQUEST|INVALID_SITE)$/);
  });

  it('rejects invalid external checkin url', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: {
        name: 'welfare-site',
        url: 'https://weight-site.example.com',
        platform: 'new-api',
        externalCheckinUrl: 'ftp://invalid.example.com',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().code).toMatch(/^(BAD_REQUEST|INVALID_SITE)$/);
  });

  it('updates per-site proxy settings for an existing site', async () => {
    const created = await app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: {
        name: 'toggle-site',
        url: 'https://toggle-site.example.com',
        platform: 'new-api',
        useSystemProxy: false,
      },
    });
    expect(created.statusCode).toBe(201);
    const site = created.json() as { id: number };

    const response = await app.inject({
      method: 'PATCH',
      url: `/api/sites/${site.id}`,
      payload: { scope: 'ordinary',
        proxyUrl: 'http://127.0.0.1:8080',
        useSystemProxy: true,
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.body).not.toMatch(/proxyUrl|customHeaders|site-client-id|127.0.0.1/);
    const payload = await db.select().from(schema.sites).get();
    expect(payload.proxyUrl).toBe('http://127.0.0.1:8080');
    expect(payload.useSystemProxy).toBe(true);
  });

  it('updates custom header override priority for an existing site', async () => {
    const created = await app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: {
        name: 'headers-priority-site',
        url: 'https://headers-priority-site.example.com',
        platform: 'new-api',
        customHeadersOverrideRequestHeaders: true,
      },
    });
    expect(created.statusCode).toBe(201);
    expect((await detailOf(created) as { customHeadersOverrideRequestHeaders?: boolean }).customHeadersOverrideRequestHeaders)
      .toBe(true);
    const site = created.json() as { id: number };

    const response = await app.inject({
      method: 'PATCH',
      url: `/api/sites/${site.id}`,
      payload: { scope: 'ordinary',
        customHeadersOverrideRequestHeaders: false,
      },
    });

    expect(response.statusCode).toBe(200);
    expect((await detailOf(response) as { customHeadersOverrideRequestHeaders?: boolean }).customHeadersOverrideRequestHeaders)
      .toBe(false);
  });

  it('clears optional editor fields when updating a site with null', async () => {
    const created = await app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: {
        name: 'editable-site',
        url: 'https://editable-site.example.com',
        platform: 'new-api',
        proxyUrl: 'http://127.0.0.1:8080',
        useSystemProxy: true,
        customHeaders: {
          'x-site-scope': 'internal',
        },
        externalCheckinUrl: 'https://checkin.example.com/welfare',
      },
    });
    expect(created.statusCode).toBe(201);
    const site = created.json() as { id: number };

    const response = await app.inject({
      method: 'PATCH',
      url: `/api/sites/${site.id}`,
      payload: { scope: 'ordinary',
        proxyUrl: null,
        useSystemProxy: false,
        customHeaders: null,
        externalCheckinUrl: null,
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.body).not.toMatch(/proxyUrl|customHeaders|site-client-id|127.0.0.1/);
    const payload = await db.select().from(schema.sites).get();
    expect(payload.proxyUrl).toBeNull();
    expect(payload.useSystemProxy).toBe(false);
    expect(payload.customHeaders).toBeNull();
    expect(payload.externalCheckinUrl).toBeNull();
  });

  it('拒绝在公开地址中提交认证字段，错误不回显原值', async () => {
    const payload = { name: 'invalid', platform: 'openai', url: 'https://site.example.test' };
    for (const fields of [
      { url: 'https://user:private@site.example.test' },
      { apiEndpoints: [{ url: 'https://api.example.test/?key=private' }] },
      { externalCheckinUrl: 'https://site.example.test/checkin#private' },
      { externalCheckinUrl: 'https://user:private@site.example.test/#/checkin' },
      { externalCheckinUrl: 'https://site.example.test/?token=private#/checkin' },
      { externalCheckinUrl: 'https://site.example.test/#/checkin?code=private' },
      { externalCheckinUrl: 'https://site.example.test/checkin/sk-private' },
      { externalCheckinUrl: 'https://site.example.test/#/daily%5Fsk-private' },
      { apiKey: 'private' },
    ]) {
      const response = await app.inject({ method: 'POST', url: '/api/sites', payload: { ...payload, ...fields } });
      expect(response.statusCode).toBe(400);
      expect(response.body).not.toContain('private');
    }
    expect(await db.select().from(schema.sites).all()).toEqual([]);
  });

  it('returns a conflict response when updating a site to an existing platform and url', async () => {
    const first = await app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: {
        name: 'first-site',
        url: 'https://first-site.example.com',
        platform: 'new-api',
      },
    });
    expect(first.statusCode).toBe(201);

    const second = await app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: {
        name: 'second-site',
        url: 'https://second-site.example.com',
        platform: 'new-api',
      },
    });
    expect(second.statusCode).toBe(201);

    const { id } = second.json() as { id: number };
    const response = await app.inject({
      method: 'PATCH',
      url: `/api/sites/${id}`,
      payload: { scope: 'ordinary',
        url: 'https://first-site.example.com/',
        platform: 'new-api',
      },
    });

    expect(response.statusCode).toBe(409);
    expect(response.json().message).toContain('已存在');
  });

  it('rejects blank platform updates instead of persisting an empty platform', async () => {
    const created = await app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: {
        name: 'editable-site',
        url: 'https://editable-site.example.com',
        platform: 'new-api',
      },
    });
    expect(created.statusCode).toBe(201);
    const site = created.json() as { id: number };

    const response = await app.inject({
      method: 'PATCH',
      url: `/api/sites/${site.id}`,
      payload: { scope: 'ordinary',
        platform: '   ',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().code).toMatch(/^(BAD_REQUEST|INVALID_SITE)$/);
  });

  it('rejects invalid custom headers json', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: {
        name: 'headers-site',
        url: 'https://headers-site.example.com',
        platform: 'new-api',
        customHeaders: '{invalid-json}',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().code).toMatch(/^(BAD_REQUEST|INVALID_SITE)$/);
  });

  it('rejects invalid custom header override priority flag', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: {
        name: 'headers-priority-site',
        url: 'https://headers-priority-site.example.com',
        platform: 'new-api',
        customHeadersOverrideRequestHeaders: 'not-a-boolean',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().code).toMatch(/^(BAD_REQUEST|INVALID_SITE)$/);
  });

  it('rejects custom headers with non-string values', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: {
        name: 'headers-site',
        url: 'https://headers-site.example.com',
        platform: 'new-api',
        customHeaders: {
          'x-site-scope': true,
        },
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().code).toMatch(/^(BAD_REQUEST|INVALID_SITE)$/);
  });

  it('rejects create payloads whose name is not a string', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: {
        name: 123,
        url: 'https://typed-site.example.com',
        platform: 'new-api',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().code).toMatch(/^(BAD_REQUEST|INVALID_SITE)$/);
  });

  it('rejects update payloads whose url is not a string', async () => {
    const created = await app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: {
        name: 'typed-site',
        url: 'https://typed-site.example.com',
        platform: 'new-api',
      },
    });
    expect(created.statusCode).toBe(201);
    const site = created.json() as { id: number };

    const response = await app.inject({
      method: 'PATCH',
      url: `/api/sites/${site.id}`,
      payload: { scope: 'ordinary',
        url: 123,
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().code).toMatch(/^(BAD_REQUEST|INVALID_SITE)$/);
  });

  it('rejects create payloads that are not objects', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: [],
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().code).toMatch(/^(BAD_REQUEST|INVALID_SITE)$/);
  });

  it('rejects update payloads that are not objects', async () => {
    const created = await app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: {
        name: 'typed-site',
        url: 'https://typed-site.example.com',
        platform: 'new-api',
      },
    });
    expect(created.statusCode).toBe(201);
    const site = created.json() as { id: number };

    const response = await app.inject({
      method: 'PATCH',
      url: `/api/sites/${site.id}`,
      payload: [],
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().code).toMatch(/^(BAD_REQUEST|INVALID_SITE)$/);
  });

  it('detects Aliyun CodingPlan endpoints with initialization preset metadata', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/site-detections',
      payload: {
        url: 'https://coding.dashscope.aliyuncs.com/v1',
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      platform: 'openai',
      initializationPresetId: 'codingplan-openai',
    });
  });

  it('creates CodingPlan sites without explicit platform by using preset-backed detection', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: {
        name: 'Aliyun CodingPlan',
        url: 'https://coding.dashscope.aliyuncs.com/v1',
      },
    });

    expect(response.statusCode).toBe(201);
    expect(response.json().initializationPresetId).toBe('codingplan-openai');
    expect(await detailOf(response)).toMatchObject({
      name: 'Aliyun CodingPlan',
      platform: 'openai',
    });
  });

  it('rejects empty detect payload urls at the route boundary', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/site-detections',
      payload: {
        url: '   ',
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().code).toMatch(/^(BAD_REQUEST|INVALID_SITE)$/);
  });

  it('does not force CodingPlan preset metadata when the user explicitly chooses generic openai', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: {
        name: 'Aliyun Generic OpenAI',
        url: 'https://coding.dashscope.aliyuncs.com/v1',
        platform: 'openai',
      },
    });

    expect(response.statusCode).toBe(201);
    expect(await detailOf(response)).toMatchObject({
      name: 'Aliyun Generic OpenAI',
      platform: 'openai',
    });
    expect(response.json().initializationPresetId).toBeNull();
  });

  it('preserves explicit preset metadata even when the preset uses a custom gateway url', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: {
        name: 'Aliyun CodingPlan Gateway',
        url: 'https://gateway.example.com/coding/v1',
        platform: 'openai',
        initializationPresetId: 'codingplan-openai',
      },
    });

    expect(response.statusCode).toBe(201);
    expect(response.json().initializationPresetId).toBe('codingplan-openai');
    expect(await detailOf(response)).toMatchObject({
      name: 'Aliyun CodingPlan Gateway',
      platform: 'openai',
    });
  });

  it('canonicalizes create payload url, strips known non-api api suffixes, and normalizes platform before persistence and conflict checks', async () => {
    const created = await app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: {
        name: 'Aliyun Generic OpenAI',
        url: 'https://coding.dashscope.aliyuncs.com/v1/ ',
        platform: ' OPENAI ',
      },
    });

    expect(created.statusCode).toBe(201);
    expect(await detailOf(created)).toMatchObject({
      name: 'Aliyun Generic OpenAI',
      url: 'https://coding.dashscope.aliyuncs.com',
      platform: 'openai',
    });

    const duplicate = await app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: {
        name: 'Aliyun Generic OpenAI Duplicate',
        url: 'https://coding.dashscope.aliyuncs.com',
        platform: 'openai',
      },
    });

    expect(duplicate.statusCode).toBe(409);
    expect(duplicate.json().message).toContain('已存在');
  });

  it('canonicalizes update payload url, strips known non-api api suffixes, and normalizes platform before saving', async () => {
    const created = await app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: {
        name: 'Update Canonicalization',
        url: 'https://update-canonicalization.example.com',
        platform: 'new-api',
      },
    });
    expect(created.statusCode).toBe(201);

    const response = await app.inject({
      method: 'PATCH',
      url: `/api/sites/${(created.json() as { id: number }).id}`,
      payload: { scope: 'ordinary',
        url: 'https://coding.dashscope.aliyuncs.com/v1/ ',
        platform: ' OPENAI ',
      },
    });

    expect(response.statusCode).toBe(200);
    expect(await detailOf(response)).toMatchObject({
      url: 'https://coding.dashscope.aliyuncs.com',
      platform: 'openai',
    });
  });

  it('preserves /api-prefixed main site paths instead of auto-stripping them', async () => {
    const created = await app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: {
        name: 'API Path Site',
        url: 'https://panel.example.com/api/v1/models',
        platform: 'openai',
      },
    });

    expect(created.statusCode).toBe(201);
    expect(await detailOf(created)).toMatchObject({
      url: 'https://panel.example.com/api/v1/models',
      platform: 'openai',
    });
  });

  it('preserves known semantic paths like codex backend-api roots', async () => {
    const created = await app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: {
        name: 'Codex Site',
        url: 'https://chatgpt.com/backend-api/codex',
        platform: 'codex',
      },
    });

    expect(created.statusCode).toBe(201);
    expect(await detailOf(created)).toMatchObject({
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
    });
  });

  it('returns canonical root urls for detect requests that hit known non-api api suffixes', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/site-detections',
      payload: {
        url: 'https://api.openai.com/v1/messages',
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      url: 'https://api.openai.com',
      platform: 'openai',
    });
  });

  it('does not strip /api-prefixed paths from detect responses', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/site-detections',
      payload: {
        url: 'https://api.openai.com/api/v1/models',
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      url: 'https://api.openai.com/api/v1/models',
      platform: 'openai',
    });
  });

  it('detects Zhipu Coding Plan OpenAI endpoint with initialization preset metadata', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/site-detections',
      payload: {
        url: 'https://open.bigmodel.cn/api/coding/paas/v4',
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json()).toMatchObject({
      platform: 'openai',
      initializationPresetId: 'zhipu-coding-plan-openai',
    });
  });

  it('detects additional vendor-specific code endpoints with initialization preset metadata', async () => {
    const cases = [
      { url: 'https://api.deepseek.com/v1', platform: 'openai', initializationPresetId: 'deepseek-openai' },
      { url: 'https://api.deepseek.com/anthropic', platform: 'claude', initializationPresetId: 'deepseek-claude' },
      { url: 'https://api.moonshot.cn/v1', platform: 'openai', initializationPresetId: 'moonshot-openai' },
      { url: 'https://api.moonshot.cn/anthropic', platform: 'claude', initializationPresetId: 'moonshot-claude' },
      { url: 'https://api.moonshot.ai/v1', platform: 'openai', initializationPresetId: 'moonshot-intl-openai' },
      { url: 'https://api.moonshot.ai/anthropic', platform: 'claude', initializationPresetId: 'moonshot-intl-claude' },
      { url: 'https://api.minimax.cn/v1', platform: 'openai', initializationPresetId: 'minimax-openai' },
      { url: 'https://api.minimax.cn/anthropic', platform: 'claude', initializationPresetId: 'minimax-claude' },
      { url: 'https://api.minimaxi.com/v1', platform: 'openai', initializationPresetId: 'minimax-openai' },
      { url: 'https://api.minimaxi.com/anthropic', platform: 'claude', initializationPresetId: 'minimax-claude' },
      { url: 'https://api-inference.modelscope.cn/v1', platform: 'openai', initializationPresetId: 'modelscope-openai' },
      { url: 'https://api-inference.modelscope.cn', platform: 'claude', initializationPresetId: 'modelscope-claude' },
      { url: 'https://ark.cn-beijing.volces.com/api/coding/v3', platform: 'openai', initializationPresetId: 'doubao-coding-openai' },
    ];

    for (const testCase of cases) {
      const response = await app.inject({
        method: 'POST',
        url: '/api/site-detections',
        payload: { url: testCase.url },
      });

      expect(response.statusCode).toBe(200);
      expect(response.json()).toMatchObject({
        platform: testCase.platform,
        initializationPresetId: testCase.initializationPresetId,
      });
    }
  });

  it('保存旧 MiniMax 站点时保留原地址、停用的连接和手动模型', async () => {
    const url = 'https://api.minimaxi.com/anthropic';
    const site = await db.insert(schema.sites).values({ name: '我的站点', platform: 'claude', url }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, accessToken: 'fixture', status: 'disabled',
    }).returning().get();
    const manual = { accountId: account.id, modelName: 'MiniMax-M2.7', isManual: true, available: true };
    await db.insert(schema.modelAvailability).values(manual).run();

    const saved = await app.inject({
      method: 'PATCH', url: `/api/sites/${site.id}`, payload: { scope: 'ordinary', url, platform: 'claude', isPinned: true },
    });
    expect(saved.statusCode).toBe(200);
    expect(await detailOf(saved)).toMatchObject({ name: '我的站点', url, isPinned: true });
    expect(await db.select().from(schema.accounts).all()).toMatchObject([{ id: account.id, status: 'disabled' }]);
    expect(await db.select().from(schema.modelAvailability).all()).toMatchObject([manual]);
  });

  it('creates Doubao Coding Plan sites without explicit platform by using preset-backed detection', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/sites',
      payload: {
        name: 'Doubao Coding Plan',
        url: 'https://ark.cn-beijing.volces.com/api/coding/v3',
      },
    });

    expect(response.statusCode).toBe(201);
    expect(response.json().initializationPresetId).toBe('doubao-coding-openai');
    expect(await detailOf(response)).toMatchObject({
      name: 'Doubao Coding Plan',
      platform: 'openai',
    });
  });
});
