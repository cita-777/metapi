import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { randomUUID } from 'node:crypto';
import { eq } from 'drizzle-orm';
import type { RemoteCallback } from 'drizzle-orm/mysql-proxy';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

// 只控制两条连接执行 SQL 的先后顺序，查询结果、行锁和事务都由真实数据库提供。
let beforeQuery: ((sql: string) => Promise<void>) | undefined;
let afterQuery: ((sql: string) => Promise<void>) | undefined;
function observe(query: RemoteCallback): RemoteCallback {
  return async (sql, ...args) => {
    await beforeQuery?.(sql);
    const result = await query(sql, ...args);
    await afterQuery?.(sql);
    return result;
  };
}

vi.mock(import('drizzle-orm/mysql-proxy'), async (original) => {
  const driver = await original();
  return { ...driver, drizzle: (query, config) => driver.drizzle(observe(query), config) };
});
vi.mock(import('drizzle-orm/pg-proxy'), async (original) => {
  const driver = await original();
  return { ...driver, drizzle: (query, config, dialect) => driver.drizzle(observe(query), config, dialect) };
});

for (const [dialect, url] of [
  ['mysql', process.env.DB_PARITY_MYSQL_URL],
  ['postgres', process.env.DB_PARITY_POSTGRES_URL],
] as const) {
  describe.skipIf(!url)(dialect + ' 账号写入与快照', () => {
    let database: Awaited<ReturnType<typeof migrateTestDb>>;
    beforeAll(async () => {
      database = await migrateTestDb();
      await database.switchRuntimeDatabase(dialect, url!);
    });
    beforeEach(async () => {
      const { db, schema: s } = database;
      for (const table of [s.resourceIdentityOperations, s.tokenRoutes, s.sites]) await db.delete(table).run();
      await db.insert(s.sites).values([
        { id: 1, name: 'source', platform: 'openrouter', url: 'https://source.example.org' },
        { id: 2, name: 'target', platform: 'openai', url: 'https://target.example.org' },
      ]).run();
      await db.insert(s.accounts).values({ id: 1, siteId: 1, accessToken: 'example-management' }).run();
    });
    afterEach(() => { beforeQuery = afterQuery = undefined; });

    it('迁入空站点时先锁住站点，并发切换管理 Key 类型被拒绝', async () => {
      const { db, schema: s } = database;
      const { commitVerifiedAccountIdentity } = await import('../services/accountIdentityService.js');
      const { updateSiteConfiguration } = await import('../services/siteConfigurationService.js');
      const source = await db.select().from(s.accounts).get();
      const target = await db.select().from(s.sites).where(eq(s.sites.id, 2)).get();
      const lockAttempt = Promise.withResolvers<void>();
      let change: ReturnType<typeof updateSiteConfiguration> | undefined;
      let unlocked: boolean | undefined;
      afterQuery = async (sql) => {
        if (!/from .sites. /i.test(sql)) return;
        afterQuery = undefined;
        // 在迁入方读完站点、尚未写账号时，从另一条连接检查锁并发起站点变更。
        unlocked = await db.transaction(async (tx: typeof db) => Boolean(await tx.select({ id: s.sites.id })
          .from(s.sites).where(eq(s.sites.id, 2)).for('update', { skipLocked: true }).get()));
        beforeQuery = async (statement) => {
          if (/from .sites. .*for update/i.test(statement)) lockAttempt.resolve();
        };
        change = updateSiteConfiguration(2, { platform: 'openrouter' });
        await (unlocked ? change : Promise.race([lockAttempt.promise, change]));
      };
      await commitVerifiedAccountIdentity(source, target, {
        expectedRevision: 1, operationKey: randomUUID(), credentialMode: 'apikey',
        accessToken: '', apiToken: 'example-model', username: null,
      });
      expect(await change).toMatchObject({ success: false, reason: 'conflict' });
      expect(unlocked).toBe(false);
      expect((await db.select().from(s.accounts).get()).siteId).toBe(2);
      expect((await db.select().from(s.sites).where(eq(s.sites.id, 2)).get()).platform).toBe('openai');
    });

    it('导出期间提交创建结果，令牌和登记不能跨越两个快照', async () => {
      const { db, schema: s } = database;
      const { exportBackup } = await import('../services/backupService.js');
      const { LEGACY_PAYLOAD_SITES_KEY } = await import('../services/sitePlatformAliases.js');
      const { setLegacyPayloadSites } = await import('../services/payloadRules.js');
      await db.delete(s.settings).where(eq(s.settings.key, LEGACY_PAYLOAD_SITES_KEY)).run();
      setLegacyPayloadSites([]);
      const operation = {
        operationKey: 'model-key:' + randomUUID(), resourceType: 'model-key', resourceId: 1,
        expectedRevision: 1, beforeIdentity: '{}', afterIdentity: '{}', result: JSON.stringify({ submitted: true }),
      };
      await db.insert(s.resourceIdentityOperations).values(operation).run();
      await db.insert(s.tokenRoutes).values({ id: 1, modelPattern: 'vendor/model' }).run();
      const tokensRead = Promise.withResolvers<void>();
      afterQuery = async (sql) => {
        if (/from .account_tokens. /i.test(sql)) tokensRead.resolve();
      };
      beforeQuery = async (sql) => {
        if (!/from .resource_identity_operations./i.test(sql)) return;
        beforeQuery = undefined;
        await tokensRead.promise;
        await db.transaction(async (tx: typeof db) => {
          await tx.update(s.sites).set({ platform: 'new-api' }).where(eq(s.sites.id, 2)).run();
          await tx.insert(s.settings).values({ key: LEGACY_PAYLOAD_SITES_KEY, value: '[2]' }).run();
          await tx.update(s.accounts).set({ apiToken: 'example-model' }).run();
          await tx.insert(s.accountTokens).values({ id: 1, accountId: 1, name: 'example', token: 'example-model', isDefault: true }).run();
          await tx.insert(s.routeChannels).values({ routeId: 1, accountId: 1, tokenId: 1 }).run();
          await tx.update(s.resourceIdentityOperations).set({ result: JSON.stringify({ committed: true, tokenId: 1 }) }).run();
        });
        setLegacyPayloadSites([2]);
      };
      const snapshot = async () => {
        const backup = await exportBackup('accounts');
        if (!('accounts' in backup)) throw new Error('缺少账号备份');
        const { sites, accounts, accountTokens, routeChannels, identityOperations } = backup.accounts;
        return [sites[1].legacyPayloadProtocol, Boolean(accounts[0].apiToken), accountTokens.length, routeChannels.length,
          JSON.parse(identityOperations![0].result)];
      };
      try {
        expect(await snapshot()).toEqual([undefined, false, 0, 0, { submitted: true }]);
        expect(await snapshot()).toEqual(['anyrouter', true, 1, 1, { committed: true, tokenId: 1 }]);
      } finally {
        setLegacyPayloadSites([]);
      }
    });
  });
}
