import { expect, it } from 'vitest';
import { usageLog } from '@/demo/fixtures/usage';
import { account, channel, downstreamKey, route, site, token } from '@/testing/records';
import { collectAttention, DAY, higherLimits, strandedModels } from './attention';

const now = Date.UTC(2026, 0, 2, 12);
const at = (offset: number) => new Date(now + offset).toISOString();
const queue = (input: Partial<Parameters<typeof collectAttention>[0]>) =>
  collectAttention({ scope: 'all', accounts: [], recent: [], keys: [], stranded: new Map(), routes: [], ...input }, now);
const failed = { ...usageLog('Normal', 4), accountId: 1, createdAt: at(0) };

it('只计算最近一次检测通过之后的失败，忽略客户端断开和别的连接', () => {
  const accounts = [account({ runtimeHealth: { state: 'healthy', reason: '', checkedAt: at(-1000) } })];
  const recent = [
    { ...failed, createdAt: at(-2000) }, { ...failed, createdAt: at(-1000) },
    { ...failed, terminationReason: 'client_abort' as const }, { ...failed, accountId: 2 },
    failed, failed, failed,
  ];
  expect(queue({ accounts, recent })).toEqual([]);
  expect(queue({ accounts, recent: [...recent, failed] })).toMatchObject([
    { kind: 'connection', lamp: 'warn', recent: { calls: 4, failed: 4 } },
  ]);
});

it('变慢和停用的连接不提醒，缺模型 Key 的连接进入账号队列，错误排在提醒前面', () => {
  const accounts = [
    account({ id: 1, runtimeHealth: { state: 'degraded', reason: '响应慢', checkedAt: null } }),
    account({ id: 2, hasModelKey: false }),
    account({ id: 3, hasModelKey: false, status: 'disabled' }),
    account({ id: 4, oauthProvider: 'codex', status: 'expired' }),
  ];
  const input = { accounts, recent: [failed, failed, failed, failed] };
  expect(queue(input).map(({ id }) => id)).toEqual(['connection:4', 'connection:2']);
  expect(queue({ ...input, scope: 'account' })).toMatchObject([{ id: 'connection:2', lamp: 'warn' }]);
  expect(queue({ ...input, scope: 'oauth' })).toMatchObject([{ id: 'connection:4', lamp: 'error' }]);
});

it('找不到通道的模型按名称合并并保留最新时间，只有一次或已有可用路由时不提醒', () => {
  const row = { ...failed, channelId: null, accountId: null, modelRequested: 'model-a' };
  const stranded = strandedModels([row, { ...row, createdAt: at(-1) }, failed, { ...row, modelRequested: 'other' }]);
  expect(stranded.get('model-a')).toEqual({ failed: 2, lastAt: at(0) });
  expect(queue({ stranded })).toMatchObject([{ kind: 'model', model: 'model-a', failed: 2, route: null }]);
  const matching = route({ modelPattern: 'model-*', channels: [channel({ enabled: false })] });
  expect(queue({ stranded, routes: [matching] })).toMatchObject([{ route: { id: matching.id } }]);
  expect(queue({ stranded, routes: [{ ...matching, channels: [channel()] }] })).toEqual([]);
  const group = { ...matching, routeMode: 'explicit_group' as const };
  expect(queue({ stranded, routes: [group] })).toMatchObject([{ kind: 'model', route: { id: group.id } }]);
  expect(queue({ stranded, routes: [{ ...group, channels: [channel()] }] })).toEqual([]);
  expect(queue({ stranded, routes: [{ ...group, enabled: false, channels: [channel()] }] })).toHaveLength(1);
});

const stranded = new Map([['model-1', { failed: 2, lastAt: at(0) }]]);

it('核对通道用最新的账号和站点状态，刚停用的连接留在列表时也会提醒模型无通道', () => {
  const input = { stranded, routes: [route()], placedAccounts: [account()] };
  expect(queue({ ...input, accounts: [account({ status: 'disabled' })] })).toMatchObject([{ kind: 'model' }]);
  expect(queue({ ...input, accounts: [account({ site: site({ status: 'disabled' }) })] })).toMatchObject([{ kind: 'model' }]);
  const inactive = channel({ account: { ...channel().account, status: 'disabled' } });
  const routes = [route({ channels: [inactive] })];
  expect(queue({ stranded, routes })).toMatchObject([{ kind: 'model' }]);
  expect(queue({ stranded, routes, accounts: [account()] })).toEqual([]);
});

it('启用的通道仍要核对站点、令牌和账号，会话过期时独立的有效令牌仍可用', () => {
  const expired = { ...channel().account, status: 'expired' };
  const withToken = channel({ tokenId: 1, token: token(), account: expired });
  const blocked = [
    channel({ site: site({ status: 'disabled' }) }),
    channel({ account: expired }),
    channel({ tokenId: 1, token: token({ enabled: false }) }),
    channel({ tokenId: 1, token: null }),
    channel({ ...withToken, account: { ...expired, status: 'disabled' } }),
  ];
  expect(queue({ stranded, routes: [route({ channels: blocked })] })).toMatchObject([{ kind: 'model' }]);
  expect(queue({ stranded, routes: [route({ channels: [...blocked, withToken] })] })).toEqual([]);
});

it('OAuth 路由池按成员判断，登记账号停用时可换成员，未返回成员详情时仍识别池通道', () => {
  const pool = channel({ oauthRouteUnitId: 8 });
  const routeUnit = {
    id: 8, name: 'pool', strategy: 'round_robin', memberCount: 2,
    members: [1, 2].map((accountId) => ({ accountId, username: null, siteName: 'test' })),
  };
  const routes = [route({ channels: [{ ...pool, routeUnit }] })];
  const disabled = account({ status: 'disabled' });
  expect(queue({ stranded, routes, accounts: [disabled, account({ id: 2 })] })).toEqual([]);
  expect(queue({ stranded, routes, accounts: [disabled, account({ id: 2, status: 'disabled' })] })).toMatchObject([{ kind: 'model' }]);
  expect(queue({ stranded, routes: [route({ channels: [pool] })] })).toEqual([]);
  expect(queue({ stranded, routes: [route({ channels: [pool] })], accounts: [disabled] })).toMatchObject([{ kind: 'model' }]);
});

it('密钥已耗尽时优先提示当前限制，恰好剩三天也会提醒', () => {
  const keys = [
    downstreamKey({ id: 1, expiresAt: at(3 * DAY) }),
    downstreamKey({ id: 2, maxCost: 0, expiresAt: at(DAY) }),
    downstreamKey({ id: 3, maxRequests: 10, usedRequests: 9 }),
    downstreamKey({ id: 4, enabled: false, expiresAt: at(-1) }),
  ];
  expect(queue({ keys })).toMatchObject([
    { limit: 'cost', lamp: 'error' }, { limit: 'expiry', lamp: 'warn' }, { limit: 'requests', lamp: 'warn' },
  ]);
  expect(queue({ keys, scope: 'oauth' })).toEqual([]);
});

it('提高额度以限额和已用量中较大者为准，保留两位有效数字并向上取整', () => {
  expect(higherLimits(0, 0)).toEqual([15, 20]);
  expect(higherLimits(100, 127)).toEqual([200, 260]);
  expect(higherLimits(0.015, 0.01)).toEqual([0.023, 0.03]);
  expect(higherLimits(1, 1, 'cost')).toEqual([1.5, 2]);
});

it('提高请求次数时先向上取整再去重，上限要大于已用次数', () => {
  expect(higherLimits(1, 1, 'requests')).toEqual([2]);
  expect(higherLimits(2, 2, 'requests')).toEqual([3, 4]);
  expect(higherLimits(1, 3, 'requests')).toEqual([5, 6]);
});
