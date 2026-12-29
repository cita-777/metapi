import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import type { FastifyInstance } from 'fastify';
import { MySqlDialect } from 'drizzle-orm/mysql-core';
import { PgDialect } from 'drizzle-orm/pg-core';
import { SQLiteSyncDialect } from 'drizzle-orm/sqlite-core';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { mergeAccountExtraConfig } from '../../services/accountExtraConfig.js';

type DbModule = typeof import('../../db/index.js');
type SearchServiceModule = typeof import('../../services/globalSearchService.js');

describe('search routes', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];
  let searchService: SearchServiceModule;

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    searchService = await import('../../services/globalSearchService.js');
    const routesModule = await import('../../trpc/index.js');

    app = await createRouteApp(routesModule.registerAdminRpc);
  });

  beforeEach(async () => {
    await db.delete(schema.accountTokens).run();
    await db.delete(schema.routeChannels).run();
    await db.delete(schema.tokenRoutes).run();
    await db.delete(schema.tokenModelAvailability).run();
    await db.delete(schema.modelAvailability).run();
    await db.delete(schema.checkinLogs).run();
    await db.delete(schema.proxyLogs).run();
    await db.delete(schema.accounts).run();
    await db.delete(schema.sites).run();
  });

  it.each([
    [' AnyRouter ', 'new-api'], ['cpa', 'cliproxyapi'], ['anthropic', 'claude'],
  ])('站点、连接和令牌都支持搜索原标识 %s 和展示标识 %s', async (platform, canonical) => {
    const url = 'https://panel.example.test';
    const site = await db.insert(schema.sites).values({ name: 'fixture', url, platform }).returning().get();
    const other = await db.insert(schema.sites).values({ name: 'sibling', url, platform: canonical }).returning().get();
    const account = await db.insert(schema.accounts).values({ siteId: site.id, accessToken: 'fixture' }).returning().get();
    const token = await db.insert(schema.accountTokens).values({ accountId: account.id, name: 'primary', token: 'fixture' }).returning().get();
    for (const query of [platform.trim().toLowerCase(), canonical]) {
      const result = await searchService.queryGlobalSearch({ query });
      const expectedSites = query === canonical ? [site.id, other.id] : [site.id];
      expect(result.sites.map((item) => item.id).sort((a, b) => a - b)).toEqual(expectedSites);
      expect(result.accounts.map((item) => item.id)).toEqual([account.id]);
      expect(result.accountTokens.map((item) => item.id)).toEqual([token.id]);
    }
  });

  it('returns apikey connections and account tokens for global search', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'searchable key site',
      url: 'https://searchable-key.example.com',
      platform: 'new-api',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: '',
      accessToken: '',
      apiToken: 'sk-searchable-key',
      status: 'active',
      extraConfig: mergeAccountExtraConfig(null, { credentialMode: 'apikey' }),
    }).returning().get();

    await db.insert(schema.accountTokens).values({
      accountId: account.id,
      name: 'searchable token',
      token: 'sk-token-searchable',
      tokenGroup: 'searchable-group',
      enabled: true,
      isDefault: true,
    }).run();

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/search',
      payload: {
        query: 'searchable',
        limit: 20,
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json().result.data).toMatchObject({
      accounts: [
        expect.objectContaining({
          id: account.id,
          segment: 'apikey',
          site: expect.objectContaining({
            name: 'searchable key site',
          }),
        }),
      ],
      accountTokens: [
        expect.objectContaining({
          name: 'searchable token',
          accountId: account.id,
          site: expect.objectContaining({
            name: 'searchable key site',
          }),
        }),
      ],
    });
  });

  it('identifies structured and legacy OAuth results for navigation', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'Mixed', url: 'https://mixed.example.com', platform: 'new-api',
    }).returning().get();
    const base = { siteId: site.id, accessToken: 'fixture' };
    await db.insert(schema.accounts).values([
      { ...base, username: 'regular' },
      { ...base, username: 'structured', oauthProvider: 'codex' },
      { ...base, username: 'legacy', extraConfig: JSON.stringify({ oauth: { provider: 'codex' } }) },
    ]).run();
    const response = await app.inject({ method: 'POST', url: '/api/trpc/search', payload: { query: 'Mixed' } });
    expect(response.json().result.data.accounts).toEqual(expect.arrayContaining([
      expect.objectContaining({ username: 'regular', isOauth: false }),
      expect.objectContaining({ username: 'structured', isOauth: true }),
      expect.objectContaining({ username: 'legacy', isOauth: true }),
    ]));
  });

  it('finds apikey accounts by the API Key display label', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'plain site',
      url: 'https://plain.example.com',
      platform: 'new-api',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: '',
      accessToken: '',
      apiToken: 'sk-only-key',
      status: 'active',
      extraConfig: mergeAccountExtraConfig(null, { credentialMode: 'apikey' }),
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/search',
      payload: {
        query: 'API Key',
        limit: 20,
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json().result.data).toMatchObject({
      accounts: [
        expect.objectContaining({
          id: account.id,
          segment: 'apikey',
        }),
      ],
    });
  });

  it('returns site matches for platform keywords in global search', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'Direct Workspace',
      url: 'https://workspace.example.com',
      platform: 'codex',
    }).returning().get();

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/search',
      payload: {
        query: 'codex',
        limit: 20,
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json().result.data).toMatchObject({
      sites: [
        expect.objectContaining({
          id: site.id,
          name: 'Direct Workspace',
          url: 'https://workspace.example.com',
        }),
      ],
    });
  });

  it('includes oauth direct-account model availability in model search results', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'codex site',
      url: 'https://chatgpt.com/backend-api/codex',
      platform: 'codex',
      status: 'active',
    }).returning().get();

    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'codex-user@example.com',
      accessToken: 'oauth-access-token',
      apiToken: null,
      status: 'active',
      extraConfig: mergeAccountExtraConfig(null, {
        credentialMode: 'session',
        oauth: {
          provider: 'codex',
          accountId: 'chatgpt-account-123',
          email: 'codex-user@example.com',
          planType: 'team',
        },
      }),
    }).returning().get();

    await db.insert(schema.modelAvailability).values({
      accountId: account.id,
      modelName: 'gpt-5.2-codex',
      available: true,
    }).run();

    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/search',
      payload: {
        query: 'gpt-5.2',
        limit: 20,
      },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json().result.data).toMatchObject({
      models: [
        expect.objectContaining({
          name: 'gpt-5.2-codex',
          accountCount: 1,
          tokenCount: 0,
          siteCount: 1,
        }),
      ],
    });
  });

  it('只返回显示与跳转所需字段，序列化响应不含任何凭据且不按凭据命中', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'narrow site',
      url: 'https://narrow.example.test',
      platform: 'new-api',
      apiKey: 'site-key-secret',
      proxyUrl: 'http://user:site-proxy-secret@proxy.example.test:8080',
      customHeaders: '{"Authorization":"site-header-secret"}',
      externalCheckinUrl: 'https://checkin-secret.example.test',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'narrow user',
      accessToken: 'access-secret',
      apiToken: 'api-secret',
      balance: 1.5,
      status: 'active',
      oauthAccountKey: 'oauth-key-secret',
      oauthProjectId: 'oauth-project-secret',
      extraConfig: mergeAccountExtraConfig(null, {
        displayName: 'narrow connection',
        note: 'note-secret',
        proxyUrl: 'http://user:account-proxy-secret@proxy.example.test:8080',
        autoRelogin: { username: 'narrow user', passwordCipher: 'cipher-secret' },
        sub2apiAuth: { refreshToken: 'refresh-secret' },
      }),
    }).returning().get();
    const token = await db.insert(schema.accountTokens).values({
      accountId: account.id, name: 'narrow token', token: 'sk-token-secret', tokenGroup: 'vip',
    }).returning().get();
    const checkinLog = await db.insert(schema.checkinLogs).values({
      accountId: account.id,
      status: 'success',
      message: 'narrow checkin',
      identitySnapshot: '{"secret":"checkin-snapshot-secret"}',
      createdAt: '2026-12-01 08:00:00',
    }).returning().get();
    const proxyLog = await db.insert(schema.proxyLogs).values({
      accountId: account.id,
      modelRequested: 'narrow-model',
      status: 'failed',
      latencyMs: 12,
      errorMessage: 'upstream-secret',
      billingDetails: '{"secret":"billing-secret"}',
      sourceSnapshot: '{"secret":"proxy-snapshot-secret"}',
      createdAt: '2026-12-01 09:00:00',
    }).returning().get();
    await db.insert(schema.tokenModelAvailability).values({
      tokenId: token.id, modelName: 'narrow-model', available: true,
    }).run();

    const response = await app.inject({ method: 'POST', url: '/api/trpc/search', payload: { query: 'narrow' } });

    expect(response.statusCode).toBe(200);
    // 精确比较整个响应：以后多返回任何一个字段都会在这里失败。
    expect(response.json().result.data).toEqual({
      sites: [{ id: site.id, name: 'narrow site', url: 'https://narrow.example.test' }],
      accounts: [{
        id: account.id, username: 'narrow user', displayName: 'narrow connection', status: 'active',
        balance: 1.5, isOauth: false, segment: 'session', site: { name: 'narrow site' },
      }],
      accountTokens: [{
        id: token.id, accountId: account.id, name: 'narrow token', tokenGroup: 'vip',
        account: { username: 'narrow user', segment: 'session' }, site: { name: 'narrow site' },
      }],
      checkinLogs: [{
        id: checkinLog.id, accountId: account.id, status: 'success', message: 'narrow checkin',
        createdAt: '2026-12-01 08:00:00', account: { username: 'narrow user' },
      }],
      proxyLogs: [{
        id: proxyLog.id, modelRequested: 'narrow-model', status: 'failed', latencyMs: 12,
        createdAt: '2026-12-01 09:00:00',
      }],
      models: [{
        name: 'narrow-model', accountCount: 1, tokenCount: 1, siteCount: 1,
      }],
    });
    expect(response.body).not.toContain('secret');

    const secretQuery = await app.inject({ method: 'POST', url: '/api/trpc/search', payload: { query: 'secret' } });
    expect(secretQuery.statusCode).toBe(200);
    expect(secretQuery.json().result.data).toEqual({
      accounts: [], accountTokens: [], sites: [], checkinLogs: [], proxyLogs: [], models: [],
    });
  });

  it('按自定义名称搜索连接时不命中其他配置项且转义通配符', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'plain site', url: 'https://plain.example.test', platform: 'new-api',
    }).returning().get();
    const named = await db.insert(schema.accounts).values({
      siteId: site.id, username: 'upstream', accessToken: 'fixture',
      extraConfig: mergeAccountExtraConfig(null, { displayName: '主力 "Team" 100%_a', note: 'backup note' }),
    }).returning().get();
    await db.insert(schema.accounts).values([
      { siteId: site.id, username: 'wildcard-false-positive', accessToken: 'fixture', extraConfig: mergeAccountExtraConfig(null, { displayName: '主力 1000xa' }) },
      { siteId: site.id, username: 'non-string-name', accessToken: 'fixture', extraConfig: JSON.stringify({ displayName: 100 }) },
      { siteId: site.id, username: 'other', accessToken: 'fixture', extraConfig: 'not json' },
      { siteId: site.id, username: 'bare', accessToken: 'fixture' },
    ]).run();
    const search = async (query: string) => {
      const response = await app.inject({ method: 'POST', url: '/api/trpc/search', payload: { query } });
      expect(response.statusCode).toBe(200);
      return response.json().result.data.accounts;
    };

    for (const query of ['主力 "team"', '100%', '100%_']) {
      expect(await search(query), query).toEqual([
        expect.objectContaining({ id: named.id, username: 'upstream', displayName: '主力 "Team" 100%_a' }),
      ]);
    }
    expect(await search('backup note')).toEqual([]);
    expect(await search('displayName')).toEqual([]);
    expect(await search('bare')).toEqual([expect.objectContaining({ username: 'bare', displayName: null })]);
  });

  it('名称含非 ASCII 大写字母时，按原样输入可以搜到', async () => {
    await db.insert(schema.sites).values({
      name: 'École Relay', url: 'https://ecole.example.test', platform: 'new-api',
    }).run();

    const response = await app.inject({ method: 'POST', url: '/api/trpc/search', payload: { query: 'École' } });

    expect(response.json().result.data.sites).toEqual([expect.objectContaining({ name: 'École Relay' })]);
  });

  it('自定义名称命中的连接排在仅按站点命中的连接之前且保持上限', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'relay', url: 'https://relay.example.test', platform: 'new-api',
    }).returning().get();
    const base = { siteId: site.id, accessToken: 'fixture' };
    await db.insert(schema.accounts).values(
      Array.from({ length: 6 }, (_, index) => ({ ...base, username: `user-${index}` })),
    ).run();
    const named = await db.insert(schema.accounts).values({
      ...base, username: 'last', extraConfig: mergeAccountExtraConfig(null, { displayName: 'relay main' }),
    }).returning().get();

    const response = await app.inject({ method: 'POST', url: '/api/trpc/search', payload: { query: 'relay' } });

    const { accounts } = response.json().result.data;
    expect(accounts).toHaveLength(4);
    expect(accounts[0]).toMatchObject({ id: named.id });
  });

  it('按 API Key 标签搜索时区分显式 session 与无额外配置的 API Key 连接', async () => {
    const site = await db.insert(schema.sites).values({
      name: 'label site', url: 'https://label.example.test', platform: 'new-api',
    }).returning().get();
    const bareApiKey = await db.insert(schema.accounts).values({
      siteId: site.id, username: 'bare-apikey', accessToken: '', apiToken: 'sk-bare',
    }).returning().get();
    await db.insert(schema.accounts).values({
      siteId: site.id,
      username: 'explicit-session',
      accessToken: '',
      extraConfig: mergeAccountExtraConfig(null, { credentialMode: 'session' }),
    }).run();

    const response = await app.inject({ method: 'POST', url: '/api/trpc/search', payload: { query: 'API Key' } });

    expect(response.statusCode).toBe(200);
    expect(response.json().result.data.accounts).toEqual([
      expect.objectContaining({ id: bareApiKey.id, username: 'bare-apikey', segment: 'apikey' }),
    ]);
  });

  it('在 SQLite、MySQL、Postgres 三种方言下生成安全的 JSON 字段提取与转义条件', () => {
    const sqlite = new SQLiteSyncDialect();
    const mysql = new MySqlDialect();
    const pg = new PgDialect();

    const sqliteQuery = sqlite.sqlToQuery(
      searchService.buildContainsIgnoreCaseCondition(
        searchService.buildExtraConfigStringField('displayName', 'sqlite'),
        '100%_Team!',
      ),
    );
    expect(sqliteQuery.sql).toContain("json_valid(\"accounts\".\"extra_config\") = 1");
    expect(sqliteQuery.sql).toContain("json_type(\"accounts\".\"extra_config\", '$.displayName') = 'text'");
    expect(sqliteQuery.sql).toContain("escape '!'");
    expect(sqliteQuery.params).toEqual(['%100!%!_Team!!%']);

    const mysqlQuery = mysql.sqlToQuery(
      searchService.buildContainsIgnoreCaseCondition(
        searchService.buildExtraConfigStringField('displayName', 'mysql'),
        '100%_Team!',
      ),
    );
    expect(mysqlQuery.sql).toContain("json_valid(`accounts`.`extra_config`) = 1");
    expect(mysqlQuery.sql).toContain("json_type(json_extract(`accounts`.`extra_config`, '$.displayName')) = 'STRING'");
    expect(mysqlQuery.sql).toContain("json_unquote(json_extract(`accounts`.`extra_config`, '$.displayName'))");
    expect(mysqlQuery.sql).toContain("escape '!'");
    expect(mysqlQuery.params).toEqual(['%100!%!_Team!!%']);

    const pgQuery = pg.sqlToQuery(
      searchService.buildContainsIgnoreCaseCondition(
        searchService.buildExtraConfigStringField('displayName', 'postgres'),
        '100%_Team!',
      ),
    );
    expect(pgQuery.sql).toContain(`jsonb_typeof(("accounts"."extra_config")::jsonb -> 'displayName') = 'string'`);
    expect(pgQuery.sql).toContain(`("accounts"."extra_config")::jsonb ->> 'displayName'`);
    expect(pgQuery.sql).toContain("escape '!'");
    expect(pgQuery.params).toEqual(['%100!%!_Team!!%']);

    expect(pg.sqlToQuery(searchService.buildApiKeyConnectionCondition('postgres')).sql).toContain(`->> 'credentialMode'`);
    expect(mysql.sqlToQuery(searchService.buildApiKeyConnectionCondition('mysql')).sql).toContain(`'$.credentialMode'`);
  });
});
