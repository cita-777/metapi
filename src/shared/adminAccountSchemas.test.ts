import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { adminAccountSchemas, siteProbeEventSchema } from './adminAccountSchemas.js';
import { oauthSessionEventSchema, oauthSessionSubscriptionSchema } from './oauthSession.js';

const sessionId = '4e01b207-484e-4f92-b703-757f7f1a0f08';
const timestamp = '2026-01-01T00:00:00.000Z';
const snapshot = {
  provider: 'codex', sessionId, revision: 2, status: 'success', identityRevision: 9,
  accountId: 2, siteId: 1, createdAt: timestamp, updatedAt: timestamp, expiresAt: timestamp,
};
const started = {
  sessionId, provider: 'codex', authorizationUrl: 'https://login.example.test/auth',
  instructions: {
    redirectUri: 'http://localhost:1455/auth/callback', callbackPath: '/auth/callback',
    callbackPort: 1455, manualCallbackDelayMs: 15000,
  },
};
const url = 'https://site.example.test/v1';
const params = { id: 1 };
const site = {
  ...params, name: 'site', url, platform: 'openai', status: 'active', checkinPreset: 'auto',
  postRefreshProbeEnabled: false, postRefreshProbeModel: '', postRefreshProbeScope: 'single',
  postRefreshProbeLatencyThresholdMs: 0, isPinned: false, sortOrder: 0, maxConcurrency: 0, globalWeight: 1,
  customHeadersOverrideRequestHeaders: false, preserveOriginalContent: false, apiEndpoints: [],
  useSystemProxy: false, hasProxy: false, hasCustomHeaders: false, externalCheckinUrl: null,
  oauthProvider: null, oauthAccountCount: 0, accountCount: 1, connectionModes: ['apikey'],
  totalBalanceUsd: -1.5, checkinDetection: null, subscriptionSummary: null,
};
const probe = { siteScope: 'ordinary', scope: 'single', modelName: 'fixture' };
const result = { scope: 'single', probed: 0, unsupported: 0, details: [] };
const credential = { siteId: 1, credentialMode: 'session', accessToken: 'fixture' };
const saved = { accountId: 2, identityRevision: 9, status: 'active', initialization: { status: 'failed', failedSteps: ['balance'] } };
const expected = { expectedIdentityRevision: 8 };

const examples = {
  listSites: { query: {}, response: [site] },
  getSite: { params, response: site },
  listCheckinPresets: { query: {}, response: [{ id: 'fixture', label: 'Fixture', platform: 'new-api', automationMode: 'recognize_only', rewardKind: 'points' }] },
  detectSiteCheckin: { params, response: { detectedAt: timestamp, state: 'needs_login', accountId: null } },
  detectSite: { body: { url }, response: { url, platform: 'openai' } },
  createSite: { body: { name: 'new', url }, response: { id: 2, initializationPresetId: null, checkinPreset: 'auto' } },
  patchSite: { params, body: { scope: 'oauth', status: 'active' }, response: { id: 1, status: 'active' } },
  probeSite: { params, body: probe, response: result },
  streamSiteProbe: { params, body: probe, event: { type: 'complete', result } },
  listAccounts: { query: { includeOauth: false, refresh: true }, response: { generatedAt: timestamp, accounts: [], sites: [] } },
  verifyAccount: { body: credential, response: { verified: false, reason: 'needs-user-id' } },
  createAccount: { body: { ...credential, platformUserId: 7 }, response: saved },
  replaceAccountSession: { params: { id: 2 }, body: { ...expected, accessToken: 'fixture', status: 'disabled' }, response: saved },
  listOAuthProviders: { query: {}, response: { providers: [], defaults: { systemProxyConfigured: true } } },
  startOAuthSession: { params: { provider: 'codex' }, body: { proxyUrl: null }, response: started },
  getOAuthSession: { params: { sessionId }, response: snapshot },
  submitOAuthCallback: { params: { sessionId }, body: { callbackUrl: started.instructions.redirectUri }, response: snapshot },
  listOAuthConnections: { query: { accountId: 2 }, response: { items: [], total: 0, limit: 10, offset: 0 } },
  startOAuthRebind: { params: { accountId: 2 }, body: expected, response: started },
  deleteOAuthConnection: { params: { accountId: 2 }, body: expected, response: null },
} satisfies Record<keyof typeof adminAccountSchemas, Record<string, unknown>>;

describe('管理端站点、账号、订阅授权契约', () => {
  it.each(Object.entries(examples))('%s 各位置可生成 JSON Schema，拒绝额外敏感字段', (operation, sample) => {
    const contract = adminAccountSchemas[operation as keyof typeof adminAccountSchemas];
    expect(Object.keys(contract).sort()).toEqual(Object.keys(sample).sort());
    for (const [part, schema] of Object.entries<z.ZodType | null>(contract)) {
      const value = (sample as Record<string, unknown>)[part];
      if (schema === null) {
        expect(value).toBeNull();
        continue;
      }
      expect(schema.parse(value)).toEqual(value);
      expect(z.toJSONSchema(schema, { io: 'input' })).toBeDefined();
      if (value && typeof value === 'object' && !Array.isArray(value)) {
        expect(schema.safeParse({ ...value, codeVerifier: 'unexpected' }).success).toBe(false);
      }
    }
  });

  it('普通编辑、授权站点恢复、站点范围和探测范围不能混用', () => {
    const patch = adminAccountSchemas.patchSite.body;
    expect(patch.safeParse({ scope: 'ordinary' }).success).toBe(false);
    expect(patch.safeParse({ scope: 'ordinary', status: 'disabled' }).success).toBe(true);
    expect(patch.safeParse({ scope: 'oauth', status: 'disabled' }).success).toBe(false);
    expect(patch.safeParse({ scope: 'oauth', status: 'active', name: 'other' }).success).toBe(false);
    expect(adminAccountSchemas.probeSite.body.safeParse({ siteScope: 'single', scope: 'ordinary' }).success).toBe(false);
    expect(siteProbeEventSchema.safeParse({ type: 'error', code: 'conflict', message: 'conflict' }).success).toBe(true);
    expect(adminAccountSchemas.getSite.response.safeParse({ ...site, url: 'https://user:pass@site.example.test' }).success).toBe(false);
    expect(adminAccountSchemas.listSites.query.safeParse({ view: 'legacy' }).success).toBe(false);
  });

  it.each([
    'https://panel.example/#/checkin', 'https://panel.example/?tab=checkin',
    'http://panel.example/#/user?tab=checkin', 'https://panel.example/#!/checkin?mode=basic',
    'https://panel.example/user_center?tab=daily_checkin#/my_task-list?view=check_in',
    'https://panel.example/basic/checkin', 'https://panel.example/#/basic/checkin',
    'https://panel.example/?tab=basic-plan', 'https://panel.example/#!/basic%2Ftasks?view=basic%5Faccount',
    'https://panel.example/basic/Overview?tab=basic-Options',
    'https://basic-plan.example/checkin', 'https://panel.example/bearer/checkin',
    'https://bearer-guide.example/#!/bearer/help?tab=bearer-plan', 'http://Bearer/2026',
    'https://panel.example/bearer/check-in', 'https://panel.example/#/bearer/check%5Fin',
    'https://panel.example/?tab=bearer-daily_checkin', 'https://panel.example/#!/bearer/sign-in',
    'https://panel.example/bearer/bearer/help', 'https://panel.example/#!/bearer%2Fbearer/daily_check-in',
  ])('手动签到页允许普通导航，主地址、检测和 API 地址仍不允许查询或片段（%#）', (link) => {
    const { createSite, patchSite, getSite, listSites, detectSite } = adminAccountSchemas;
    expect(createSite.body.safeParse({ name: 'new', url, externalCheckinUrl: link }).success).toBe(true);
    expect(patchSite.body.safeParse({ scope: 'ordinary', externalCheckinUrl: link }).success).toBe(true);
    expect(getSite.response.safeParse({ ...site, externalCheckinUrl: link }).success).toBe(true);
    expect(listSites.response.safeParse([{ ...site, externalCheckinUrl: link }]).success).toBe(true);
    const { search, hash } = new URL(link);
    const validSiteUrl = !search && !hash;
    expect(detectSite.body.safeParse({ url: link }).success).toBe(validSiteUrl);
    expect(getSite.response.safeParse({ ...site, url: link }).success).toBe(validSiteUrl);
    for (const fields of [{ url: link }, { apiEndpoints: [{ url: link }] }]) {
      expect(createSite.body.safeParse({ name: 'new', url, ...fields }).success).toBe(validSiteUrl);
      expect(patchSite.body.safeParse({ scope: 'ordinary', ...fields }).success).toBe(validSiteUrl);
    }
  });

  it.each([
    'https://user:pass@panel.example/#/checkin', 'https://panel.example/#private',
    'https://panel.example/#access_token=private', 'https://panel.example/?api_key=private#/checkin',
    'https://panel.example/#/checkin?%74oken=private', 'https://panel.example/#/checkin?tab=ok&code=private',
    'https://panel.example/#/checkin?tab=Bearer%20private', 'https://panel.example/#/checkin/%73k-private',
    'https://panel.example/checkin/sk-private', 'https://panel.example/#/checkin?tab=eyJabc.def.ghi',
    'https://panel.example/#/checkin/access_token/private', 'https://sk-private.example/#/checkin',
    'https://panel.example/checkin?tab=basic-dXNlcjpwYXNz', 'https://panel.example/#!/basic%2FdTpw',
    'https://panel.example/#/checkin?view=Basic%20dTpw', 'https://basic-dTpw.example/checkin',
    'https://panel.example/basic-dH4%2FOmZha2U', 'https://panel.example/?tab=basic-dH4_OmZha2U',
    'https://panel.example/Basic-plan/basic_dGVzdDp0ZXN0', 'https://panel.example/#/bearer/private',
    'https://panel.example/?tab=bearer-abc123', 'https://bearer-0123456789abcdef.example/checkin',
    'https://panel.example/#/bearer/check-in-token', 'https://panel.example/?tab=bearer-daily_secret',
    'https://panel.example/bearer/private', 'https://panel.example/bearer/bearer/private',
    'https://panel.example/#/bearer/bearer/check-in-token', 'https://panel.example/#!/bearer%5FBearer%2Fabc123',
    'https://panel.example/#!/bearer-abc.def.ghi', 'https://panel.example/bearer-opaque~value',
    'https://bearer-aBcDeFg.example/checkin', 'https://panel.example/?tab=basic_basic-dTpw',
    ...['sk-example', 'nap_example', 'sess-example', 'AIzaExample', 'Basic%2DdXNlcjpwYXNz', 'Bearer%5Fsecret'].flatMap(value => [
      `https://panel.example/daily_${value}`, `https://panel.example/checkin?tab=daily_${value}`,
      `https://panel.example/#/daily%5F${value}`, `https://panel.example/#/checkin?tab=daily%5F${value}`,
      `https://panel.example/#!/daily%5F${value}`, `https://panel.example/#!/checkin?tab=daily%5F${value}`,
    ]),
  ])('手动签到链接不接受凭据、授权回调和不透明片段，读写契约保持一致（%#）', (externalCheckinUrl) => {
    expect(adminAccountSchemas.createSite.body.safeParse({ name: 'new', url, externalCheckinUrl }).success).toBe(false);
    expect(adminAccountSchemas.patchSite.body.safeParse({ scope: 'ordinary', externalCheckinUrl }).success).toBe(false);
    expect(adminAccountSchemas.getSite.response.safeParse({ ...site, externalCheckinUrl }).success).toBe(false);
    expect(adminAccountSchemas.listSites.response.safeParse([{ ...site, externalCheckinUrl }]).success).toBe(false);
  });

  it('写入前提必须是正整数，身份、授权材料和平台凭据只出现于约定位置', () => {
    for (const operation of ['replaceAccountSession', 'startOAuthRebind', 'deleteOAuthConnection'] as const) {
      const { body } = adminAccountSchemas[operation];
      const valid = examples[operation].body;
      expect(body.safeParse(valid).success).toBe(true);
      for (const expectedIdentityRevision of [0, -1, undefined, 1.5, '1']) {
        expect(body.safeParse({ ...valid, expectedIdentityRevision }).success).toBe(false);
      }
    }
    expect(adminAccountSchemas.verifyAccount.response.safeParse({ verified: true, ...credential }).success).toBe(false);
    expect(adminAccountSchemas.createAccount.response.safeParse({ ...saved, initialization: { status: 'failed' } }).success).toBe(false);
    expect(adminAccountSchemas.getOAuthSession.params.safeParse({ sessionId: 'provider-state' }).success).toBe(false);
    expect(oauthSessionSubscriptionSchema.parse({ sessionId, afterRevision: 2 })).toEqual({ sessionId, afterRevision: 2 });
    expect(oauthSessionSubscriptionSchema.safeParse({ sessionId, afterRevision: -1 }).success).toBe(false);
    for (const key of ['state', 'codeVerifier', 'authorizationUrl', 'accessToken', 'refreshToken', 'providerData', 'error']) {
      expect(oauthSessionEventSchema.safeParse({ type: 'snapshot', session: { ...snapshot, [key]: 'unexpected' } }).success).toBe(false);
    }
  });
});
