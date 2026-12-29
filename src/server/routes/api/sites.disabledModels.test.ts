import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import type { FastifyInstance } from 'fastify';
import { describe, expect, it, beforeAll, beforeEach } from 'vitest';
import { eq, sql } from 'drizzle-orm';

type DbModule = typeof import('../../db/index.js');

describe('sites disabled models API', () => {
    let app: FastifyInstance;
    let db: DbModule['db'];
    let schema: DbModule['schema'];

    beforeAll(async () => {
        ({ db, schema } = await migrateTestDb());
        const routesModule = await import('./adminHttp.js');

        app = await createRouteApp(routesModule.adminHttpRoutes, (await import('../../trpc/index.js')).registerAdminRpc);
    });

    beforeEach(async () => {
        await db.delete(schema.siteDisabledModels).run();
        await db.delete(schema.accounts).run();
        await db.delete(schema.sites).run();
    });

    it('returns empty list for a new site', async () => {
        const site = await db.insert(schema.sites).values({
            name: 'test-site',
            url: 'https://test-site.example.com',
            platform: 'new-api',
        }).returning().get();

        const resp = await app.inject({
            method: 'GET', url: '/api/trpc/sites.disabledModels', query: { input: JSON.stringify({ id: site.id }) },
        });

        expect(resp.statusCode).toBe(200);
        const body = resp.json().result.data;
        expect(body.siteId).toBe(site.id);
        expect(body.models).toEqual([]);
    });

    it('整站模型名单写入失败时，保留原名单与可用状态', async () => {
        const site = await db.insert(schema.sites).values({
            name: 'fixture', url: 'https://site.example.test', platform: 'new-api',
        }).returning().get();
        const account = await db.insert(schema.accounts).values({ siteId: site.id, accessToken: 'fixture' }).returning().get();
        await db.insert(schema.modelAvailability).values({ accountId: account.id, modelName: 'old', available: false }).run();
        await db.insert(schema.siteDisabledModels).values({ siteId: site.id, modelName: 'old' }).run();
        await db.run(sql`CREATE TRIGGER stop_model_insert BEFORE INSERT ON site_disabled_models
            BEGIN SELECT RAISE(FAIL, 'fixture insert failed'); END`);
        try {
            const response = await app.inject({
                method: 'POST', url: '/api/trpc/sites.replaceDisabledModels',
            payload: { scope: 'ordinary', siteId: site.id, models: ['new'] },
            });
            expect(response.statusCode).toBe(500);
            expect(await db.select().from(schema.siteDisabledModels).all()).toMatchObject([{ modelName: 'old' }]);
            expect(await db.select().from(schema.modelAvailability).all()).toMatchObject([{ modelName: 'old', available: false }]);
        } finally {
            await db.run(sql`DROP TRIGGER stop_model_insert`);
        }
    });

    it('sets and retrieves disabled models', async () => {
        const site = await db.insert(schema.sites).values({
            name: 'test-site',
            url: 'https://test-site.example.com',
            platform: 'new-api',
        }).returning().get();

        const putResp = await app.inject({
            method: 'POST', url: '/api/trpc/sites.replaceDisabledModels',
            payload: { scope: 'ordinary', siteId: site.id, models: ['gpt-4o', 'claude-sonnet-4-5-20250929'] },
        });

        expect(putResp.statusCode).toBe(200);
        const putBody = putResp.json().result.data;
        expect(putBody.models).toHaveLength(2);
        expect(putBody.models).toContain('gpt-4o');
        expect(putBody.models).toContain('claude-sonnet-4-5-20250929');

        const getResp = await app.inject({
            method: 'GET', url: '/api/trpc/sites.disabledModels', query: { input: JSON.stringify({ id: site.id }) },
        });

        expect(getResp.statusCode).toBe(200);
        const getBody = getResp.json().result.data;
        expect(getBody.models).toHaveLength(2);
        expect(getBody.models).toContain('gpt-4o');
        expect(getBody.models).toContain('claude-sonnet-4-5-20250929');
    });

    it('replaces disabled models on the next mutation', async () => {
        const site = await db.insert(schema.sites).values({
            name: 'test-site',
            url: 'https://test-site.example.com',
            platform: 'new-api',
        }).returning().get();

        await app.inject({
            method: 'POST', url: '/api/trpc/sites.replaceDisabledModels',
            payload: { scope: 'ordinary', siteId: site.id, models: ['gpt-4o', 'gpt-3.5-turbo'] },
        });

        const putResp = await app.inject({
            method: 'POST', url: '/api/trpc/sites.replaceDisabledModels',
            payload: { scope: 'ordinary', siteId: site.id, models: ['claude-sonnet-4-5-20250929'] },
        });

        expect(putResp.statusCode).toBe(200);
        const body = putResp.json().result.data;
        expect(body.models).toEqual(['claude-sonnet-4-5-20250929']);

        // Verify old models are removed
        const getResp = await app.inject({
            method: 'GET', url: '/api/trpc/sites.disabledModels', query: { input: JSON.stringify({ id: site.id }) },
        });
        const getBody = getResp.json().result.data;
        expect(getBody.models).toEqual(['claude-sonnet-4-5-20250929']);
    });

    it('clears disabled models with empty array', async () => {
        const site = await db.insert(schema.sites).values({
            name: 'test-site',
            url: 'https://test-site.example.com',
            platform: 'new-api',
        }).returning().get();

        await app.inject({
            method: 'POST', url: '/api/trpc/sites.replaceDisabledModels',
            payload: { scope: 'ordinary', siteId: site.id, models: ['gpt-4o'] },
        });

        const putResp = await app.inject({
            method: 'POST', url: '/api/trpc/sites.replaceDisabledModels',
            payload: { scope: 'ordinary', siteId: site.id, models: [] },
        });

        expect(putResp.statusCode).toBe(200);
        expect(putResp.json().result.data.models).toEqual([]);

        const getResp = await app.inject({
            method: 'GET', url: '/api/trpc/sites.disabledModels', query: { input: JSON.stringify({ id: site.id }) },
        });
        expect(getResp.json().result.data.models).toEqual([]);
    });

    it('returns 404 for non-existent site', async () => {
        const getResp = await app.inject({
            method: 'GET', url: '/api/trpc/sites.disabledModels', query: { input: JSON.stringify({ id: 99999 }) },
        });
        expect(getResp.statusCode).toBe(404);

        const putResp = await app.inject({
            method: 'POST', url: '/api/trpc/sites.replaceDisabledModels',
            payload: { scope: 'ordinary', siteId: 99999, models: ['gpt-4o'] },
        });
        expect(putResp.statusCode).toBe(404);
    });

    it('returns 400 when models is not an array', async () => {
        const site = await db.insert(schema.sites).values({
            name: 'test-site',
            url: 'https://test-site.example.com',
            platform: 'new-api',
        }).returning().get();

        const resp = await app.inject({
            method: 'POST', url: '/api/trpc/sites.replaceDisabledModels',
            payload: { scope: 'ordinary', siteId: site.id, models: 'not-an-array' },
        });
        expect(resp.statusCode).toBe(400);
    });

    it('returns 400 when models contains non-string entries', async () => {
        const site = await db.insert(schema.sites).values({
            name: 'test-site',
            url: 'https://test-site.example.com',
            platform: 'new-api',
        }).returning().get();

        const resp = await app.inject({
            method: 'POST', url: '/api/trpc/sites.replaceDisabledModels',
            payload: { scope: 'ordinary', siteId: site.id, models: ['gpt-4o', 123] },
        });
        expect(resp.statusCode).toBe(400);
        expect(resp.json()).toMatchObject({ error: { data: { code: 'BAD_REQUEST' } } });
    });

    it('deduplicates model names', async () => {
        const site = await db.insert(schema.sites).values({
            name: 'test-site',
            url: 'https://test-site.example.com',
            platform: 'new-api',
        }).returning().get();

        const putResp = await app.inject({
            method: 'POST', url: '/api/trpc/sites.replaceDisabledModels',
            payload: { scope: 'ordinary', siteId: site.id, models: ['gpt-4o', 'gpt-4o', 'gpt-4o'] },
        });

        expect(putResp.statusCode).toBe(200);
        expect(putResp.json().result.data.models).toEqual(['gpt-4o']);
    });

    it('恢复测试时禁用的模型后，连接里的模型重新可用并能生成路由通道', async () => {
        const createAccount = async (name: string) => {
            const site = await db.insert(schema.sites).values({
                name, url: `https://${name}.example.com`, platform: 'openai',
            }).returning().get();
            const account = await db.insert(schema.accounts).values({
                siteId: site.id, username: name, accessToken: '', apiToken: 'sk-test', status: 'active',
                extraConfig: JSON.stringify({ credentialMode: 'apikey' }),
            }).returning().get();
            await db.insert(schema.modelAvailability).values(['GPT-4o', 'still-disabled', 'not-listed'].map((modelName) => ({
                accountId: account.id, modelName, available: false,
            }))).run();
            await db.insert(schema.siteDisabledModels).values(['gpt-4o', 'still-disabled'].map((modelName) => ({
                siteId: site.id, modelName,
            }))).run();
            return { site, account };
        };
        const target = await createAccount('restore-target');
        const other = await createAccount('restore-other');
        const availableOf = async (accountId: number) => (await db.select().from(schema.modelAvailability)
            .where(eq(schema.modelAvailability.accountId, accountId)).all())
            .filter((row) => row.available).map((row) => row.modelName);

        const response = await app.inject({
            method: 'POST', url: '/api/trpc/sites.replaceDisabledModels',
            payload: { scope: 'ordinary', siteId: target.site.id, models: ['still-disabled'] },
        });

        expect(response.statusCode).toBe(200);
        // 只恢复这次从名单移除的模型，大小写不同也算同一个；其他站点不受影响。
        expect(await availableOf(target.account.id)).toEqual(['GPT-4o']);
        expect(await availableOf(other.account.id)).toEqual([]);

        const { rebuildTokenRoutesFromAvailability } = await import('../../services/modelService.js');
        await rebuildTokenRoutesFromAvailability();
        const channels = await db.select().from(schema.routeChannels)
            .where(eq(schema.routeChannels.accountId, target.account.id)).all();
        expect(channels).toHaveLength(1);
    });

    it('停用的连接不随站点恢复模型', async () => {
        const site = await db.insert(schema.sites).values({
            name: 'inactive', url: 'https://inactive.example.com', platform: 'openai',
        }).returning().get();
        const account = await db.insert(schema.accounts).values({
            siteId: site.id, username: 'inactive', accessToken: '', apiToken: 'sk-test', status: 'expired',
        }).returning().get();
        await db.insert(schema.modelAvailability).values({ accountId: account.id, modelName: 'gpt-4o', available: false }).run();
        await db.insert(schema.siteDisabledModels).values({ siteId: site.id, modelName: 'gpt-4o' }).run();

        await app.inject({ method: 'POST', url: '/api/trpc/sites.replaceDisabledModels',
            payload: { scope: 'ordinary', siteId: site.id, models: [] } });

        const rows = await db.select().from(schema.modelAvailability)
            .where(eq(schema.modelAvailability.accountId, account.id)).all();
        expect(rows.map((row) => row.available)).toEqual([false]);
    });

    it('deletes disabled models when site is deleted (cascade)', async () => {
        const site = await db.insert(schema.sites).values({
            name: 'delete-test',
            url: 'https://delete-test.example.com',
            platform: 'new-api',
        }).returning().get();

        await app.inject({
            method: 'POST', url: '/api/trpc/sites.replaceDisabledModels',
            payload: { scope: 'ordinary', siteId: site.id, models: ['gpt-4o', 'claude-sonnet-4-5-20250929'] },
        });

        await db.delete(schema.sites).where(eq(schema.sites.id, site.id)).run();

        const rows = await db.select().from(schema.siteDisabledModels)
            .where(eq(schema.siteDisabledModels.siteId, site.id))
            .all();
        expect(rows).toHaveLength(0);
    });
});
