import { getRequiredRow, migrateTestDb, parseStoredJson } from '../test-fixtures/tempDb.js';
import { EventEmitter, once } from 'node:events';
import { createServer, type Server } from 'node:http';
import { eq, sql } from 'drizzle-orm';
import { beforeAll, beforeEach, afterAll, describe, expect, it, vi } from 'vitest';
const smtp = vi.hoisted(() => vi.fn().mockResolvedValue({ accepted: ['local@example.test'] }));
vi.mock('nodemailer', () => ({ default: { createTransport: () => ({ sendMail: smtp }) } }));
let database: Awaited<ReturnType<typeof migrateTestDb>>;
let config: typeof import('../config.js')['config'];
let observer: typeof import('./balanceNotificationService.js');
let notifications: typeof import('./notifyService.js');
let alerts: typeof import('./alertService.js');
let server: Server;
const base = { url: '' };
const received: Array<{ path: string; body: string }> = [];

beforeAll(async () => {
  database = await migrateTestDb();
  config = (await import('../config.js')).config;
  observer = await import('./balanceNotificationService.js');
  notifications = await import('./notifyService.js');
  alerts = await import('./alertService.js');
  server = createServer((request, response) => {
    const chunks: Buffer[] = [];
    request.on('data', (chunk: Buffer) => chunks.push(chunk));
    request.on('end', () => {
      const path = request.url ?? '';
      received.push({ path, body: Buffer.concat(chunks).toString() });
      if (path === '/lost') return response.destroy();
      const status = /^\/(307|308)(?:\/|$)/.exec(path)?.[1];
      if (status) {
        response.writeHead(Number(status), { location: '/delivered' });
        return response.end();
      }
      response.setHeader('content-type', 'application/json');
      if (path === '/fail') response.statusCode = 503;
      if (path === '/reject') response.statusCode = 400;
      if (path === '/timeout') response.statusCode = 408;
      response.end(JSON.stringify({ ok: true }));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('missing local port');
  base.url = `http://127.0.0.1:${address.port}`;
});
beforeEach(async()=>{
  const {db,schema}=database;await db.delete(schema.accounts).run();await db.delete(schema.sites).run();await db.delete(schema.settings).run();await db.delete(schema.events).run();received.length=0;smtp.mockClear();
  Object.assign(config,{notifyEnabled:true,notifyErrors:true,notifyBalance:true,notifyBalanceThresholdUsd:1,notifyCooldownSec:0,webhookEnabled:true,webhookUrl:`${base.url}/webhook`,barkEnabled:false,serverChanEnabled:false,telegramEnabled:false,smtpEnabled:false});
  await db.insert(schema.sites).values({id:1,name:'local site',url:'https://local.example',platform:'new-api'}).run();await db.insert(schema.accounts).values({id:1,siteId:1,accessToken:'fixture-secret',username:'local user',identityRevision:1}).run();
});
afterAll(async () => {
  await new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
});

const account=async()=>{const row:typeof database.schema.accounts.$inferSelect|undefined=await database.db.select().from(database.schema.accounts).where(eq(database.schema.accounts.id,1)).get();if(!row)throw new Error('missing account');return row;};

describe('automatic and manual notifications',()=>{
  it('blocks automatic delivery while preserving events, and manual tests bypass only the global gate',async()=>{
    config.notifyEnabled=false;await alerts.reportProxyAllFailed({model:'example',reason:'fixture failure'});expect(received).toHaveLength(0);expect(await database.db.select().from(database.schema.events).all()).toHaveLength(1);
    const result=await notifications.sendNotification('manual test','local payload','info',{manualTest:true,bypassThrottle:true});expect(result.channels).toEqual([{channel:'webhook',attempted:true,succeeded:true,error:null}]);expect(received[0].body).toContain('local payload');
    config.webhookEnabled=false;await notifications.sendNotification('manual test','disabled channel','info',{manualTest:true,bypassThrottle:true});expect(received).toHaveLength(1);
  });
  it.each([307, 308])('收到 HTTP %s 不重复投递，逐项返回原状态', async (status) => {
    const url = base.url + '/' + status;
    Object.assign(config, {
      webhookUrl: url, barkEnabled: true, barkUrl: url,
      telegramEnabled: true, telegramApiBaseUrl: url, telegramBotToken: 'test:local', telegramChatId: '123',
    });
    const result = await notifications.sendNotification('test', 'local', 'info', { manualTest: true, bypassThrottle: true });
    expect(received).toHaveLength(3);
    expect(result).toMatchObject({ attempted: 3, succeeded: 0, failed: 3 });
    for (const channel of result.channels) expect(channel.error).toBe(`${channel.channel}: 通知渠道响应 HTTP ${status}`);
  });

  it('returns independent local webhook, Telegram and SMTP outcomes with redacted failures',async()=>{
    Object.assign(config,{webhookUrl:`${base.url}/fail`,telegramEnabled:true,telegramApiBaseUrl:base.url,telegramBotToken:'test:local',telegramChatId:'123',smtpEnabled:true,smtpHost:'unused-local-stub',smtpPort:25,smtpFrom:'from@example.test',smtpTo:'local@example.test'});
    const result=await notifications.sendNotification('channel test','payload','info',{manualTest:true,bypassThrottle:true});expect(result).toMatchObject({attempted:3,succeeded:2,failed:1,failedChannels:['webhook']});expect(result.channels.find((row)=>row.channel==='webhook')?.error).toContain('HTTP 503');expect(JSON.stringify(result)).not.toContain('test:local');expect(received.find((row)=>row.path.includes('sendMessage'))?.body).toContain('"chat_id":"123"');expect(smtp).toHaveBeenCalledOnce();
  });
  it('uses persistent identity-aware threshold crossings and ignores unknown currency and OAuth quota',async()=>{
    const row=await account();await observer.observeAccountBalance(row,'site',{balance:0,used:0,quota:0});expect(received).toHaveLength(0);
    await observer.observeAccountBalance({...row,oauthProvider:'codex',oauthAccountKey:'subject'},'site',{currency:'USD',balance:0,used:0,quota:0});expect(received).toHaveLength(0);
    await observer.observeAccountBalance(row,'site',{currency:'USD',balance:0.5,used:0,quota:1});await observer.observeAccountBalance(row,'site',{currency:'USD',balance:0.4,used:0,quota:1});expect(received).toHaveLength(1);
    const state=await getRequiredRow(database.db.select().from(database.schema.settings).where(eq(database.schema.settings.key,'balance_alert_state:1')));expect(parseStoredJson(state.value)).toMatchObject({notified:true,below:true,revision:1});
    await observer.observeAccountBalance(row,'site',{currency:'USD',balance:2,used:0,quota:2});await observer.observeAccountBalance(row,'site',{currency:'USD',balance:0.2,used:0,quota:2});expect(received).toHaveLength(2);
    await database.db.update(database.schema.accounts).set({identityRevision:2}).where(eq(database.schema.accounts.id,1)).run();config.notifyBalanceThresholdUsd=3;await observer.observeAccountBalance(row,'site',{currency:'USD',balance:0,used:0,quota:0});expect(received).toHaveLength(2);
  });
  it.each([['/lost', 1], ['/fail', 1], ['/timeout', 1], ['/reject', 2]])(
    '低余额提醒只在明确拒绝后允许下次观测补发（%s）', async (path, attempts) => {
      const row = await account();
      config.webhookUrl = base.url + path;
      const observation = { currency: 'USD' as const, balance: 0.5, used: 0, quota: 1 };
      await observer.observeAccountBalance(row, 'site', observation);
      config.webhookUrl = base.url + '/webhook';
      await observer.observeAccountBalance(row, 'site', observation);
      expect(received).toHaveLength(attempts);
      expect(await database.db.select().from(database.schema.events).all()).toHaveLength(1);
      await observer.observeAccountBalance(row, 'site', { ...observation, balance: 2 });
      await observer.observeAccountBalance(row, 'site', observation);
      expect(received).toHaveLength(attempts + 1);
    },
  );

  it('相同时间戳下，前一次迟到的成功回执也不能覆盖新一次低余额提醒', async ({ onTestFinished }) => {
    vi.useFakeTimers({ toFake: ['Date'] });
    onTestFinished(() => { vi.useRealTimers(); });
    const row = await account();
    const observe = (balance: number) =>
      observer.observeAccountBalance(row, 'site', { currency: 'USD', balance, used: 0, quota: 2 });
    const gate = new EventEmitter();
    const started = once(gate, 'started');
    smtp.mockImplementationOnce(() => {
      const receipt = once(gate, 'delivered');
      gate.emit('started');
      return receipt;
    });
    Object.assign(config, {
      webhookEnabled: false, smtpEnabled: true, smtpHost: 'localhost', smtpPort: 25,
      smtpFrom: 'from@example.test', smtpTo: 'local@example.test',
    });
    const first = observe(0.5);
    try {
      await started;
      await observe(2);
      Object.assign(config, { smtpEnabled: false, webhookEnabled: true, webhookUrl: base.url + '/reject' });
      await observe(0.5);
    } finally {
      gate.emit('delivered');
      await first;
    }
    config.webhookUrl = base.url + '/webhook';
    await observe(0.5);
    expect(received.map(request => request.path)).toEqual(['/reject', '/webhook']);
    expect(await database.db.select().from(database.schema.events).all()).toHaveLength(2);
  });

  it('余额提醒不修改账号，即使并发观测或余额恢复', async () => {
    const { db, schema } = database;
    const row = await account();
    const observe = (balance: number) =>
      observer.observeAccountBalance(row, 'site', { currency: 'USD', balance, used: 0, quota: 2 });
    await db.run(sql`CREATE TRIGGER reject_touch BEFORE UPDATE ON accounts BEGIN SELECT RAISE(ABORT, 'unrelated account write'); END`);
    try {
      await Promise.all(Array.from({ length: 8 }, () => observe(0.5)));
      await observe(0.3);
      await observe(2);
      await observe(0.4);
      expect(received).toHaveLength(2);
      expect(await account()).toEqual(row);
      expect(await db.select().from(schema.events).all()).toHaveLength(2);
    } finally {
      await db.run(sql`DROP TRIGGER reject_touch`);
    }
  });

  it('恢复备份后账号编号和代次复用，旧凭据的观测不能给新账号发提醒', async () => {
    const { db, schema } = database;
    const stale = await account();
    await db.update(schema.accounts).set({ accessToken: 'new-fixture' }).where(eq(schema.accounts.id, stale.id)).run();
    const observation = { currency: 'USD' as const, balance: 0.5, used: 0, quota: 2 };
    await observer.observeAccountBalance(stale, 'site', observation);
    expect(received).toHaveLength(0);
    expect(await db.select().from(schema.events).all()).toHaveLength(0);
    expect(await db.select().from(schema.settings).all()).toHaveLength(0);
    await observer.observeAccountBalance(await account(), 'site', observation);
    expect(received).toHaveLength(1);
  });

  it('事件写入失败时回滚低余额标记，下一次余额观测仍能提醒', async () => {
    const { db, schema } = database;
    const row = await account();
    const observation = { currency: 'USD' as const, balance: 0.5, used: 0, quota: 1 };
    await db.run(sql`CREATE TRIGGER reject_event BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT, 'fail'); END`);
    try {
      await expect(observer.observeAccountBalance(row, 'site', observation)).rejects.toThrow();
      expect(received).toHaveLength(0);
      expect(await db.select().from(schema.settings).where(eq(schema.settings.key, 'balance_alert_state:1')).get()).toBeUndefined();
    } finally {
      await db.run(sql`DROP TRIGGER reject_event`);
    }
    await Promise.all(Array.from({ length: 5 }, () => observer.observeAccountBalance(row, 'site', observation)));
    expect(received).toHaveLength(1);
    expect(await db.select().from(schema.events).all()).toHaveLength(1);
  });

  it('timestamps a low-balance event at observation even if the transaction finishes later', async ({ onTestFinished }) => {
    config.notifyEnabled = false;
    const row = await account();
    vi.useFakeTimers({ toFake: ['Date'], now: new Date('2012-03-04T05:06:07.890Z') });
    onTestFinished(() => { vi.useRealTimers(); });

    const observation = observer.observeAccountBalance(row, 'site', { currency: 'USD', balance: 0.5, used: 0, quota: 1 });
    vi.setSystemTime(new Date('2012-03-04T05:06:10Z'));
    await observation;

    expect(await database.db.select().from(database.schema.events).all()).toMatchObject([
      { title: '账号余额不足', createdAt: '2012-03-04 05:06:07' },
    ]);
  });

  it('preserves low-balance events when notifications are off and notifies after enabling',async()=>{
    config.notifyEnabled=false;const row=await account();await observer.observeAccountBalance(row,'site',{currency:'USD',balance:0.5,used:0,quota:1});expect(received).toHaveLength(0);expect(await database.db.select().from(database.schema.events).all()).toHaveLength(1);
    config.notifyEnabled=true;await observer.observeAccountBalance(row,'site',{currency:'USD',balance:0.5,used:0,quota:1});expect(received).toHaveLength(1);
  });
  it('does not expire a later account identity from an earlier token failure',async()=>{
    await database.db.update(database.schema.accounts).set({identityRevision:2,status:'active'}).where(eq(database.schema.accounts.id,1)).run();await alerts.reportTokenExpired({accountId:1,expectedIdentityRevision:1,detail:'expired'});expect((await account()).status).toBe('active');expect(received).toHaveLength(0);expect(await database.db.select().from(database.schema.events).all()).toHaveLength(0);
  });
});
