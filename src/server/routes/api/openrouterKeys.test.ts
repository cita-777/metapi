import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import { createHash, randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import { eq, sql } from 'drizzle-orm';
import { afterAll, beforeAll, beforeEach, expect, it, vi } from 'vitest';

const management = 'sk-or-v1-synthetic-manager';
const modelKey = 'sk-or-v1-synthetic-model';
const digest = (key: string) => createHash('sha256').update(key).digest('hex');
const owner = { accountId: 1, siteId: 1, expectedIdentityRevision: 1 };
const key = (value: string, name = '测试 Key') => ({
  hash: digest(value), name, label: 'sk-or-v1-syn...test', disabled: false, limit: 12, limit_remaining: 10,
  limit_reset: 'weekly', usage: 2, expires_at: null as string | null, include_byok_in_limit: true,
});
let keys: ReturnType<typeof key>[];
let listStatus: number;
let verifyStatus: number;
let writeStatus: number;
let onPage: ((offset: number) => void) | undefined;
const hidden = new Set<string>();
let beforeDetail: (() => Promise<void>) | undefined;
let beforeWrite: (() => Promise<void>) | undefined;
let repeatPage: boolean;
const offsets: number[] = [];
const writes: { method: string; body?: unknown }[] = [];
const upstream = createServer(async (req, res) => {
  const url = new URL(req.url!, 'http://localhost');
  const send = (status: number, payload: object) => res.writeHead(status, { 'Content-Type': 'application/json' })
    .end(JSON.stringify({ ...payload, ignored: management }));
  const authorized = req.headers.authorization === 'Bearer ' + management;
  if (url.pathname === '/key') return send(verifyStatus, { data: { is_management_key: authorized } });
  if (url.pathname === '/models/user') return send(200, { data: [{ id: 'local/test', architecture: { modality: 'text->text' } }] });
  if (!authorized) return send(403, {});
  if (url.pathname === '/keys' && req.method === 'POST') return send(201, { data: key(modelKey), key: modelKey });
  if (url.pathname === '/keys') {
    if (url.searchParams.get('include_disabled') !== 'true' || url.searchParams.get('include_expired') !== 'true') return send(400, {});
    const offset = Number(url.searchParams.get('offset'));
    offsets.push(offset);
    onPage?.(offset);
    const visible = keys.filter((item) => !hidden.has(item.hash));
    return send(listStatus, { data: repeatPage ? visible.slice(0, 1) : visible.slice(offset, offset + 2) });
  }
  const target = keys.find((item) => url.pathname === '/keys/' + item.hash);
  if (!target) return send(404, {});
  if (req.method === 'GET') {
    await beforeDetail?.();
    return send(200, { data: target });
  }
  let raw = '';
  for await (const chunk of req) raw += chunk;
  const body = raw ? JSON.parse(raw) : undefined;
  writes.push({ method: req.method!, body });
  await beforeWrite?.();
  if (!writeStatus) return req.socket.destroy();
  if (writeStatus === 202) return send(202, { deleted: true, data: { ...target, ...body } });
  if (writeStatus !== 200) return send(writeStatus, { error: { message: target.hash + modelKey } });
  if (req.method === 'DELETE') {
    keys.splice(keys.indexOf(target), 1);
    return send(200, { deleted: true });
  }
  Object.assign(target, body, { limit_remaining: 0.25 });
  return send(200, { data: target });
});

let database: Awaited<ReturnType<typeof migrateTestDb>>;
let app: Awaited<ReturnType<typeof createRouteApp>>;
let url: string;
beforeAll(async () => {
  database = await migrateTestDb();
  app = await createRouteApp((await import('./accountTokens.js')).accountTokensRoutes);
  await new Promise<void>((resolve) => upstream.listen(0, '127.0.0.1', resolve));
  const address = upstream.address();
  if (!address || typeof address === 'string') throw new Error();
  url = 'http://127.0.0.1:' + address.port;
});
afterAll(() => new Promise<void>((resolve) => upstream.close(() => resolve())));
beforeEach(async () => {
  const { db, schema } = database;
  await db.delete(schema.resourceIdentityOperations).run();
  await db.delete(schema.tokenRoutes).run();
  await db.delete(schema.sites).run();
  await db.insert(schema.sites).values({ id: 1, name: '本地', url, platform: 'openrouter' }).run();
  await db.insert(schema.accounts).values({ id: 1, siteId: 1, accessToken: management }).run();
  (await import('../../services/tokenRouter.js')).invalidateTokenRouterCache();
  keys = [key(modelKey), key(management, '管理'), { ...key('off'), disabled: true }, { ...key('expired'), expires_at: '2001-01-01T00:00:00Z' }];
  offsets.length = writes.length = 0;
  listStatus = writeStatus = verifyStatus = 200;
  repeatPage = false;
  hidden.clear();
  onPage = undefined;
  beforeDetail = beforeWrite = undefined;
});

const post = (payload: Record<string, unknown>, path = '/api/account-tokens/openrouter') =>
  app.inject({ method: 'POST', url: path, payload: { ...owner, ...payload } });
const list = async () => {
  const result = await post({ action: 'list' });
  expect(result.statusCode).toBe(200);
  expect(result.body).not.toContain(management);
  expect(result.body).not.toContain(modelKey);
  expect(result.body).not.toContain(keys[0].hash);
  expect(result.body).not.toContain('"nameFingerprint"');
  return result.json().items;
};
const update = (ref: string, changes: Record<string, unknown>) => post({ action: 'update', ref, changes });
const remove = (ref: string) => post({ action: 'delete', ref, confirm: true });
const local = async () => database.db.select().from(database.schema.accountTokens).all();

it('按实际条数翻页到空页，显示停用和过期，拒绝重复页与无权限清单', async () => {
  expect(await list()).toMatchObject([
    { name: '测试 Key', label: keys[0].label, usage: 2, limit: 12, remaining: 10, reset: 'weekly', local: null },
    { currentManagement: true }, { disabled: true }, { expired: true, expiresAt: keys[3].expires_at },
  ]);
  expect(offsets).toEqual([0, 2, 4]);
  repeatPage = true;
  expect((await post({ action: 'list' })).statusCode).toBeGreaterThanOrEqual(400);
  listStatus = 403;
  const denied = await post({ action: 'list' });
  expect(denied.json().message).toContain('权限');
  expect(denied.body).not.toContain(management);
});

it('限额只提交实际修改字段，零、不限、留空和边界分别处理，采用返回的剩余额度', async () => {
  const [{ ref }] = await list();
  for (const limit of [0, null, 0.000001, 999999.99]) {
    expect((await update(ref, { limit })).json()).toMatchObject({ item: { remaining: 0.25, limit, reset: 'weekly' } });
  }
  for (const changes of [{}, { limit: '' }, { limit: 1e-7 }, { limit: -1 }, { limit: 1e6 }, { limit: 0, limit_reset: null }]) {
    expect((await update(ref, changes)).statusCode).toBe(400);
  }
  expect(writes).toEqual([0, null, 0.000001, 999999.99].map((limit) => ({ method: 'PATCH', body: { limit } })));
});

it('只允许操作已读列表的同一站点和连接，保护当前管理 Key，删除必须确认', async () => {
  const [first, manager] = await list();
  expect((await remove(manager.ref)).statusCode).toBe(400);
  expect((await update(manager.ref, { disabled: true })).statusCode).toBe(400);
  expect((await post({ action: 'delete', ref: first.ref })).statusCode).toBe(400);
  expect((await remove(keys[0].hash)).statusCode).toBeGreaterThanOrEqual(400);
  expect((await post({ action: 'delete', ref: first.ref, siteId: 2, confirm: true })).statusCode).toBe(409);
  const { db, schema } = database;
  await db.update(schema.accounts).set({ identityRevision: 2 }).run();
  expect((await remove(first.ref)).statusCode).toBe(409);
  expect((await post({ action: 'delete', ref: first.ref, expectedIdentityRevision: 2, confirm: true })).statusCode).toBe(409);
  expect(writes).toHaveLength(0);
});

it('核对单条期间站点变动则拒绝发送；提交后换绑也不修改新连接的本地记录', async () => {
  const { db, schema } = database;
  const [{ ref }] = await list();
  beforeDetail = async () => { await db.update(schema.sites).set({ url: url + '/changed' }).run(); };
  expect((await remove(ref)).statusCode).toBe(409);
  expect(writes).toHaveLength(0);
  beforeDetail = undefined;
  await db.update(schema.sites).set({ url }).run();
  beforeWrite = async () => { await db.update(schema.accounts).set({ identityRevision: 2 }).run(); };
  await db.insert(schema.accountTokens).values({ accountId: 1, name: '甲', token: modelKey }).run();
  const conflict = await update(ref, { disabled: true });
  expect(conflict.statusCode).toBe(409);
  expect(conflict.json()).toMatchObject({ refreshRequired: true, message: '上游操作已完成，本地状态未同步，请刷新列表核对' });
  expect(await local()).toMatchObject([{ enabled: true }]);
});

it.each(['新名称', ' 测试 Key '])('列表读取后原始名称改为「%s」时拒绝旧删除确认，也不接受工作区变更', async (name) => {
  const [{ ref }] = await list();
  keys[0].name = name;
  expect((await remove(ref)).statusCode).toBe(409);
  Object.assign(keys[0], { workspace_id: 'changed' });
  expect((await update(ref, { disabled: true })).statusCode).toBe(409);
  expect(writes).toHaveLength(0);
});

it('打码后的显示名相同也要拒绝旧删除确认，回执不包含原始名称和指纹', async () => {
  const original = 'sk-or-team-a';
  const renamed = 'sk-or-team-b';
  keys[0].name = original;
  const [item] = await list();
  expect(item.name).toBe('••••');
  keys[0].name = renamed;
  const conflict = await remove(item.ref);
  expect(conflict.statusCode).toBe(409);
  expect(writes).toHaveLength(0);
  const [current] = await list();
  expect(current.name).toBe(item.name);
  const responses = JSON.stringify([item, conflict.json(), current]);
  expect(responses).not.toContain(original);
  expect(responses).not.toContain(renamed);
  expect(responses).not.toMatch(/[a-f0-9]{64}/);
  expect((await remove(current.ref)).statusCode).toBe(200);
  expect(writes.map(({ method }) => method)).toEqual(['DELETE']);
});

it('上游标识包含被打码的原始名称时，列表和修改回执均不回显', async () => {
  keys[0].name = 'sk-or-team-label';
  keys[0].label = keys[0].name + '...001';
  const [item] = await list();
  const updated = await update(item.ref, { limit: 8 });
  expect(updated.statusCode).toBe(200);
  for (const row of [item, updated.json().item]) {
    expect(row).toMatchObject({ name: '••••', label: '••••' });
    expect(row).not.toHaveProperty('nameFingerprint');
  }
});

it.each(['delete', 'disable', 'limit'])('%s 连接断开只写一次，提示核对，不回显上游错误或凭据', async (action) => {
  const submit = (ref: string) => action === 'delete' ? remove(ref) : update(ref, action === 'disable' ? { disabled: true } : { limit: 3 });
  for (const status of [0, 408, 503, 403, 202]) {
    const [{ ref }] = await list();
    writes.length = 0;
    writeStatus = status;
    const response = await submit(ref);
    expect(writes).toHaveLength(1);
    expect(response.json().message).toContain(status === 403 ? '权限' : '结果未确认，请刷新列表核对');
    expect(response.json().refreshRequired === true).toBe(status !== 403);
    for (const value of [modelKey, management, keys[0].hash]) expect(response.body).not.toContain(value);
  }
});

it('仅按完整值与 hash 匹配，粘贴和备份恢复后保持关联，移除本地后失效', async () => {
  const { exportBackup, importBackup } = await import('../../services/backupService.js');
  const [{ ref }] = await list();
  const use = (token: string) => post({ action: 'use', ref, token });
  expect((await use('sk-or-v1-syn-other-test')).statusCode).toBe(400);
  expect(await local()).toHaveLength(0);
  expect((await use(modelKey)).json()).toMatchObject({ item: { local: 'enabled' } });
  const backup = await exportBackup('accounts');
  await importBackup(backup);
  const [row] = await local();
  expect((await list())[0].local).toBe('enabled');
  expect((await app.inject({ method: 'DELETE', url: '/api/account-tokens/' + row.id })).statusCode).toBe(200);
  expect((await list())[0].local).toBeNull();
  expect(writes).toHaveLength(0);
});

it('停用已创建的 Key 后清理默认回退并停止选路，恢复上游不替用户启用本地', async () => {
  const { tokenRouter } = await import('../../services/tokenRouter.js');
  const created = await post({ creationId: randomUUID() }, '/api/account-tokens');
  expect(created.statusCode).toBe(200);
  const [{ ref, local: state }] = await list();
  expect(state).toBe('enabled');
  expect((await tokenRouter.selectChannel('local/test'))?.channel.tokenId).toBe(created.json().id);
  expect((await update(ref, { disabled: true })).json()).toMatchObject({ item: { disabled: true, local: 'disabled' } });
  expect(await tokenRouter.selectChannel('local/test')).toBeNull();
  expect((await update(ref, { disabled: false })).json()).toMatchObject({ item: { disabled: false, local: 'disabled' } });
  expect(await local()).toMatchObject([{ enabled: false, isDefault: false }]);
  expect(writes.map(({ body }) => body)).toEqual([{ disabled: true }, { disabled: false }]);
});

it.each([200, 404])('删除上游（%i）保留本地记录，处理重复值，忽略旧身份', async (status) => {
  const { db, schema } = database;
  await db.insert(schema.accountTokens).values([
    { accountId: 1, token: modelKey, name: 'A', isDefault: true },
    { accountId: 1, token: modelKey, name: 'B' },
    { accountId: 1, token: modelKey, name: 'C', identityStatus: 'quarantined' },
    { accountId: 1, token: 'other', name: 'D' },
  ]).run();
  const [{ ref }] = await list();
  writeStatus = status;
  const response = await remove(ref);
  expect(response.json()).toMatchObject({ success: true, item: null, missing: status === 404 });
  expect(await local()).toMatchObject([{ enabled: false }, { enabled: false }, { enabled: true }, { enabled: true, isDefault: true }]);
  expect((await db.select().from(schema.accounts).where(eq(schema.accounts.id, 1)).get()).apiToken).toBe('other');
});

it('已关联的手填 Key 经备份恢复后列表缺失，须以单条 404 为准；改值后不能沿用旧关联', async () => {
  const { db, schema } = database;
  const { exportBackup, importBackup } = await import('../../services/backupService.js');
  expect((await post({ token: modelKey }, '/api/account-tokens')).statusCode).toBe(200);
  const [first] = await list();
  expect(first.local).toBe('enabled');
  const backup = await exportBackup('accounts');
  if (!('accounts' in backup)) throw new Error();
  expect(backup.accounts.identityOperations?.some((op) => JSON.parse(op.afterIdentity).hash === keys[0].hash)).toBe(true);
  await importBackup(backup);
  const original = keys.shift()!;
  await list();
  expect(await local()).toMatchObject([{ enabled: false }]);
  await db.update(schema.accountTokens).set({ token: 'replacement', enabled: true }).run();
  keys.unshift(original);
  expect((await list())[0].local).toBeNull();
  expect((await remove(first.ref)).statusCode).toBe(200);
  expect(await local()).toMatchObject([{ enabled: true }]);
});

it('上游停用或过期时不允许从本地单条或批量重新启用，恢复后仍需手动启用', async () => {
  const { db, schema } = database;
  await db.insert(schema.accountTokens).values([
    { id: 31, accountId: 1, token: modelKey, name: 'A' },
    { id: 32, accountId: 1, token: 'expired', name: 'B' },
    { id: 33, accountId: 1, token: 'off', name: 'C', enabled: false },
  ]).run();
  keys[0].disabled = true;
  const items = await list();
  expect(items[0].local).toBe('disabled');
  expect(items[3].local).toBe('disabled');
  const enable = () => app.inject({ method: 'PUT', url: '/api/account-tokens/31', payload: { enabled: true } });
  expect((await enable()).statusCode).toBe(409);
  const bulk = await app.inject({ method: 'POST', url: '/api/account-tokens/batch', payload: { ids: [31, 32], action: 'enable' } });
  expect(bulk.json().successIds).toEqual([]);
  expect((await update(items[2].ref, { disabled: false })).json().item.local).toBe('disabled');
  expect((await update(items[0].ref, { disabled: false })).json().item.local).toBe('disabled');
  expect((await enable()).statusCode).toBe(200);
  expect(await local()).toMatchObject([{ enabled: true }, { enabled: false }, { enabled: false }]);
});

it('不将粘贴时的类型验证 404 误认为上游已删除', async () => {
  const [{ ref }] = await list();
  verifyStatus = 404;
  const response = await post({ action: 'use', ref, token: modelKey });
  expect(response.statusCode).toBeGreaterThanOrEqual(400);
  expect(response.json().missing).toBeUndefined();
  expect(await local()).toHaveLength(0);
});

it('批量恢复本地前仍要复核单条查询期间的连接代次', async () => {
  const { db, schema } = database;
  await db.insert(schema.accountTokens).values({ id: 41, accountId: 1, name: 'A', token: modelKey, enabled: false }).run();
  await list();
  beforeDetail = async () => { await db.update(schema.accounts).set({ identityRevision: 2 }).run(); };
  const response = await app.inject({ method: 'POST', url: '/api/account-tokens/batch', payload: { ids: [41], action: 'enable' } });
  expect(response.json().successIds).toEqual([]);
  expect(await local()).toMatchObject([{ enabled: false }]);
});

const restoreToken = (batch: boolean) => batch
  ? app.inject({ method: 'POST', url: '/api/account-tokens/batch', payload: { ids: [51], action: 'enable' } })
  : app.inject({ method: 'PUT', url: '/api/account-tokens/51', payload: { enabled: true } });

it.each([false, true])('上游正在停用时，本地恢复排队后核对最新状态（批量 %s）', async (batch) => {
  const { db, schema } = database;
  await db.insert(schema.accountTokens).values({ id: 51, accountId: 1, name: 'A', token: modelKey, enabled: false }).run();
  const [{ ref }] = await list();
  const entered = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  beforeWrite = () => { entered.resolve(); return release.promise; };
  const disabling = update(ref, { disabled: true }).then((res) => res);
  await entered.promise;
  const service = await import('../../services/accountTokenService.js');
  const lock = service.withAccountTokenSyncLock;
  const queued = Promise.withResolvers<void>();
  const observed = vi.spyOn(service, 'withAccountTokenSyncLock').mockImplementation((...args) => {
    const result = lock(...args);
    queued.resolve();
    return result;
  });
  const restoring = restoreToken(batch).then((res) => res);
  try {
    // 只在恢复请求已排队，或未排队就返回后，才放行上游停用。
    await Promise.race([queued.promise, restoring]);
  } finally {
    observed.mockRestore();
    release.resolve();
  }
  expect((await disabling).statusCode).toBe(200);
  const restored = await restoring;
  if (batch) expect(restored.json()).toMatchObject({ successIds: [], failedItems: [{ id: 51 }] });
  else expect(restored.statusCode).toBe(409);
  expect(await local()).toMatchObject([{ enabled: false }]);
});

it('恢复等锁超时单条返回 409、批量逐项失败，普通编辑不排队', async () => {
  const { db, schema } = database;
  await db.insert(schema.accountTokens).values({ id: 51, accountId: 1, name: 'A', token: modelKey, enabled: false }).run();
  const { withAccountTokenSyncLock } = await import('../../services/accountTokenService.js');
  const release = Promise.withResolvers<void>();
  const holding = withAccountTokenSyncLock(1, () => release.promise);
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
  try {
    const edit = await app.inject({ method: 'PUT', url: '/api/account-tokens/51', payload: { name: '已改名' } });
    expect(edit.statusCode).toBe(200);
    const single = restoreToken(false).then((res) => res);
    const bulk = restoreToken(true).then((res) => res);
    await vi.waitFor(() => expect(vi.getTimerCount()).toBeGreaterThanOrEqual(2));
    await vi.advanceTimersByTimeAsync(15_000);
    const message = '这个账号正在新建或同步令牌，请稍后再试';
    expect((await single).statusCode).toBe(409);
    expect((await single).json()).toMatchObject({ message });
    expect((await bulk).json()).toMatchObject({ successIds: [], failedItems: [{ id: 51, message }] });
  } finally {
    vi.useRealTimers();
    release.resolve();
    await holding;
  }
  await withAccountTokenSyncLock(1, async () => { expect(await local()).toMatchObject([{ name: '已改名', enabled: false }]); });
});

it.each(['分页', '补查单条'])('%s期间到期的 Key 按对齐时刻停用，界面与本地一致', async (mode) => {
  const { db, schema } = database;
  await db.insert(schema.accountTokens).values([
    { accountId: 1, name: 'A', token: modelKey },
    { accountId: 1, name: 'B', token: 'second' },
  ]).run();
  keys.push(key('second'));
  vi.useFakeTimers({ toFake: ['Date'] });
  try {
    const expires = Date.now() + 1000;
    keys[0].expires_at = new Date(expires).toISOString();
    const advance = () => vi.setSystemTime(expires);
    if (mode === '分页') {
      onPage = (offset) => { if (offset === 2) advance(); };
    } else {
      await list();
      hidden.add(digest(modelKey));
      hidden.add(digest('second'));
      let reads = 0;
      beforeDetail = async () => { if (++reads === 2) advance(); };
    }
    const result = await post({ action: 'list' });
    expect(result.statusCode).toBe(200);
    if (mode === '分页') expect(result.json().items[0]).toMatchObject({ expired: true, local: 'disabled' });
    expect(await local()).toMatchObject([{ enabled: false }, { enabled: true }]);
  } finally {
    vi.useRealTimers();
  }
});

it.each(['PATCH', 'DELETE'])('%s 已确认而本地更新失败，明确提示刷新且不重发上游写入', async (method) => {
  const { db, schema } = database;
  await db.insert(schema.accountTokens).values({ accountId: 1, name: 'A', token: modelKey }).run();
  const [{ ref }] = await list();
  await db.run(sql`CREATE TRIGGER fail_local_disable BEFORE UPDATE OF enabled ON account_tokens
    WHEN NEW.enabled = 0 BEGIN SELECT RAISE(ABORT, 'fixture write failed'); END`);
  try {
    const result = await (method === 'DELETE' ? remove(ref) : update(ref, { disabled: true }));
    expect(result.json()).toMatchObject({
      success: false, refreshRequired: true, message: '上游操作已完成，本地状态未同步，请刷新列表核对',
    });
    expect(await local()).toMatchObject([{ enabled: true }]);
  } finally {
    await db.run(sql`DROP TRIGGER fail_local_disable`);
  }
  expect((await post({ action: 'list' })).json()).toMatchObject({ localChanged: true });
  expect(await local()).toMatchObject([{ enabled: false }]);
  expect(writes).toEqual([{ method, body: method === 'DELETE' ? undefined : { disabled: true } }]);
});
