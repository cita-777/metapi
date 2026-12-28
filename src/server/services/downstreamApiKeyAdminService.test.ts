import { migrateTestDb } from '../test-fixtures/tempDb.js';
import { eq, sql } from 'drizzle-orm';
import { afterEach, beforeAll, beforeEach, expect, it, vi } from 'vitest';
import { keyBatchResultForIds, keyBatchResultSchema, maskedDownstreamKeySchema } from '../../shared/keyAdminContracts.js';

let database: typeof import('../db/index.js');
let keys: typeof import('./downstreamApiKeyAdminService.js');
const secret = 'sk-downstream-SYNTHETIC-01';
const replacement = 'sk-downstream-SYNTHETIC-02';
beforeAll(async () => {
  database = await migrateTestDb();
  keys = await import('./downstreamApiKeyAdminService.js');
});
beforeEach(async () => {
  const { db, schema } = database;
  await db.delete(schema.downstreamApiKeys).run();
  await db.insert(schema.downstreamApiKeys).values([
    { id: 8, key: secret, name: 'first', tags: '["Paid","team"]', groupName: 'before', usedRequests: 12, usedCost: 1.25,
      maxCost: 5, allowedRouteIds: '[17]', supportedModels: '["fixture"]' },
    { id: 9, key: 'sk-short', name: 'second', enabled: false },
  ]).run();
});
afterEach(() => { vi.restoreAllMocks(); });

it('列表只给掩码，读取时重新鉴权并禁止缓存，密钥轮换后无旧值，拒绝信息不含明文', async () => {
  const { db, schema } = database;
  const writes = (['warn', 'error', 'info', 'log', 'debug'] as const).map((level) =>
    vi.spyOn(console, level).mockImplementation(() => {}));
  const access = { canReadSecret: vi.fn(() => true), preventCaching: vi.fn() };
  await db.update(schema.downstreamApiKeys).set({ description: 'echo ' + secret }).where(eq(schema.downstreamApiKeys.id, 8)).run();
  const list = await keys.listAdminDownstreamKeys();
  expect(list).toMatchObject([{ id: 9, keyMasked: '****' }, { id: 8, keyMasked: 'sk-d****C-01' }]);
  expect(maskedDownstreamKeySchema.safeParse({ ...list[0], key: secret }).success).toBe(false);
  expect(maskedDownstreamKeySchema.safeParse({ ...list[0], keyMasked: secret }).success).toBe(false);
  access.canReadSecret.mockReturnValueOnce(false);
  await expect(keys.readDownstreamKeySecret({ id: 8 }, access)).rejects.toMatchObject({ code: 'forbidden' });
  expect(await keys.readDownstreamKeySecret({ id: 8 }, access)).toEqual({ id: 8, value: secret });
  await db.update(schema.downstreamApiKeys).set({ key: replacement }).where(eq(schema.downstreamApiKeys.id, 8)).run();
  expect(await keys.readDownstreamKeySecret({ id: 8 }, access)).toEqual({ id: 8, value: replacement });
  expect(access.preventCaching).toHaveBeenCalledTimes(2);
  access.canReadSecret.mockReturnValueOnce(true).mockReturnValueOnce(false);
  await expect(keys.readDownstreamKeySecret({ id: 8 }, access)).rejects.toMatchObject({ code: 'forbidden' });
  access.canReadSecret.mockImplementationOnce(() => { throw new Error(replacement); });
  const failure = await keys.readDownstreamKeySecret({ id: 8 }, access).catch((error: Error) => error);
  expect(failure).toMatchObject({ code: 'unavailable' });
  const observed = JSON.stringify([list, await db.select().from(schema.events).all(), writes.map((spy) => spy.mock.calls),
    access.canReadSecret.mock.calls, String(failure), failure]);
  for (const marker of [secret, replacement, 'sk-short']) expect(observed).not.toContain(marker);
});

it('按首次选择顺序逐项报告，重置用量不修改策略，分组与标签一起更新、清除', async () => {
  const ids = [8, 99, 9, 8];
  const reset = await keys.maintainDownstreamKeys({ action: 'resetUsage', ids });
  expect(reset.outcomes).toMatchObject([
    { id: 8, status: 'updated' }, { id: 99, status: 'failed', code: 'not_found' }, { id: 9, status: 'unchanged' },
  ]);
  expect(reset.outcomes.map(Object.keys)).toEqual([['id', 'status'], ['id', 'status', 'code', 'message'], ['id', 'status']]);
  expect(keyBatchResultSchema.safeParse({ ...reset, undo: {} }).success).toBe(false);
  const validate = keyBatchResultForIds(ids);
  expect(validate.safeParse(reset).success).toBe(true);
  expect(validate.safeParse({ outcomes: reset.outcomes.slice(1) }).success).toBe(false);
  expect(validate.safeParse({ outcomes: [...reset.outcomes.slice(1), reset.outcomes[1]] }).success).toBe(false);
  expect(validate.safeParse({ outcomes: [...reset.outcomes.slice(1), { status: 'updated', id: 7 }] }).success).toBe(false);
  const metadata = await keys.maintainDownstreamKeys({
    action: 'updateMetadata', ids, groupOperation: 'set', groupName: ' after ', tagOperation: 'append', tags: ['paid', 'VIP', 'vip'],
  });
  expect(metadata.outcomes.map(({ status }) => status)).toEqual(['updated', 'failed', 'updated']);
  const enabled = await keys.maintainDownstreamKeys({ action: 'enable', ids });
  expect(enabled.outcomes.map(({ status }) => status)).toEqual(['unchanged', 'failed', 'updated']);
  expect(await keys.listAdminDownstreamKeys()).toMatchObject([
    { id: 9, enabled: true, tags: ['paid', 'VIP'], groupName: 'after' },
    { id: 8, usedCost: 0, usedRequests: 0, maxCost: 5, allowedRouteIds: [17], supportedModels: ['fixture'],
      tags: ['paid', 'team', 'VIP'], groupName: 'after' },
  ]);
  await keys.maintainDownstreamKeys({ ids: [8], action: 'updateMetadata', groupOperation: 'clear' });
  await keys.maintainDownstreamKeys({ ids: [8], action: 'disable' });
  await keys.maintainDownstreamKeys({ ids: [9], action: 'delete' });
  expect(await keys.listAdminDownstreamKeys()).toMatchObject([{ id: 8, enabled: false, groupName: null, tags: ['paid', 'team', 'VIP'] }]);
});

it('单项写入失败会回滚，异常参数不回显，其余项仍可完成；取消不重放', async () => {
  const { db } = database;
  await db.run(sql`create trigger reject_key before update on downstream_api_keys when old.id = 8
    begin select raise(abort, 'sk-downstream-SYNTHETIC-01'); end`);
  try {
    const receipt = await keys.maintainDownstreamKeys({ ids: [8, 9], action: 'enable' });
    expect(receipt.outcomes[0].status).toBe('unchanged');
    const reset = await keys.maintainDownstreamKeys({ ids: [8, 9], action: 'disable' });
    expect(reset.outcomes).toMatchObject([{ id: 8, status: 'unconfirmed' }, { id: 9, status: 'updated' }]);
    expect(JSON.stringify(reset)).not.toContain(secret);
    const controller = new AbortController();
    controller.abort();
    expect((await keys.maintainDownstreamKeys({ ids: [8, 9], action: 'delete' }, controller.signal)).outcomes)
      .toEqual([{ id: 8, status: 'cancelled' }, { id: 9, status: 'cancelled' }]);
    expect(await keys.listAdminDownstreamKeys()).toMatchObject([{ id: 9, enabled: false }, { id: 8, enabled: true }]);
  } finally {
    await db.run(sql`drop trigger reject_key`);
  }
});

it('拒绝空批次、超过 500 项、非安全整数以及互相冲突的元数据，不截断或部分执行', async () => {
  for (const input of [
    ...[[], [8, 0], [8, 1.2], ['8'], [Number.MAX_SAFE_INTEGER + 1], Array(501).fill(8)].map((ids) => ({ ids, action: 'disable' })),
    { action: 'enable', ids: [9], undo: true }, { action: 'updateMetadata', ids: [8], groupOperation: 'set' },
    { action: 'updateMetadata', ids: [8], tagOperation: 'append', tags: [' '] },
    { action: 'updateMetadata', ids: [8], groupOperation: 'clear', groupName: 'x' },
  ]) {
    await expect(keys.maintainDownstreamKeys(input)).rejects.toMatchObject({ code: 'invalid_input', statusCode: 400 });
  }
  expect(await keys.listAdminDownstreamKeys()).toMatchObject([{ enabled: false }, { enabled: true, groupName: 'before' }]);
});
