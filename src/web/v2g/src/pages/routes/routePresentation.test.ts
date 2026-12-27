import { describe, expect, it } from 'vitest';
import type { RouteDecisionCandidate } from '../../../../../shared/tokenRouteContract';
import {
  applyChannelPriorityDrop,
  buildChannelPriorityBuckets,
  buildDraftNewRoute,
  channelName,
  channelStatus,
  channelSummary,
  eligibleChannels,
  explainReason,
  hasCooldown,
  moveChannelByStep,
  moveChannelToTier,
  routeKind,
  routePayload,
  splitOf,
  standingOf,
  validateRoute,
  type RouteChannel,
  type RouteConnection,
  type RouteItem,
} from './routePresentation';

const channel = (id: string, priority = 0, value: Partial<RouteChannel> = {}): RouteChannel => ({
  id,
  connId: `channel:${id}`,
  accountId: Number(id),
  tokenId: null,
  oauthRouteUnitId: null,
  sourceModel: 'model-a',
  weight: 10,
  priority,
  sortOrder: 0,
  on: true,
  ...value,
});

const routeOf = (value: Partial<RouteItem> = {}): RouteItem => ({
  ...buildDraftNewRoute('model-a'),
  id: '1',
  channels: [channel('1')],
  ...value,
});

const candidate = (channelId: number, value: Partial<RouteDecisionCandidate> = {}): RouteDecisionCandidate => ({
  channelId,
  accountId: channelId,
  username: 'user',
  siteName: '站点',
  tokenName: '',
  priority: 0,
  weight: 10,
  eligible: true,
  recentlyFailed: false,
  avoidedByRecentFailure: false,
  probability: 100,
  reason: '',
  ...value,
});

const decided = (...candidates: RouteDecisionCandidate[]) =>
  routeOf({
    decision: { requestedModel: 'model-a', actualModel: 'model-a', matched: true, summary: [], candidates },
  });

/** 每一档里的通道编号，例如 [['1', '2'], ['3']]。 */
const tiers = (channels: RouteChannel[]) =>
  buildChannelPriorityBuckets(channels).map((bucket) => bucket.channels.map((item) => item.id));

describe('优先级分档', () => {
  it('按数值从小到大分档，档内保持原来的顺序；数值不连续也从 P0 开始数', () => {
    const buckets = buildChannelPriorityBuckets([channel('3', 20), channel('1', 5), channel('2', 5)]);
    expect(buckets.map((bucket) => [bucket.displayTier, bucket.priority])).toEqual([[0, 5], [1, 20]]);
    expect(tiers([channel('3', 20), channel('1', 5), channel('2', 5)])).toEqual([['1', '2'], ['3']]);
  });

  it('移到已有的档时排在那一档最后', () => {
    const moved = moveChannelToTier([channel('1'), channel('2'), channel('3', 1)], 'channel:1', 1);
    expect(tiers(moved)).toEqual([['2'], ['3', '1']]);
  });

  it('移到不存在的档时新建一档，原来那一档空了就合上', () => {
    expect(tiers(moveChannelToTier([channel('1'), channel('2')], 'channel:1', 1))).toEqual([['2'], ['1']]);
    const closed = moveChannelToTier([channel('1'), channel('2', 1), channel('3', 2)], 'channel:2', 2);
    expect(tiers(closed)).toEqual([['1'], ['3', '2']]);
    expect(closed.map((item) => item.priority)).toEqual([0, 1, 1]);
  });

  it('档位没有变化或找不到通道时原样返回', () => {
    const channels = [channel('1'), channel('2', 1)];
    expect(moveChannelToTier(channels, 'channel:1', 0)).toBe(channels);
    expect(moveChannelToTier(channels, 'channel:9', 1)).toBe(channels);
  });

  it('逐位移动会跨档，到头后不再动', () => {
    const channels = [channel('1'), channel('2'), channel('3', 1)];
    expect(tiers(moveChannelByStep(channels, 'channel:1', 'down'))).toEqual([['2', '1'], ['3']]);
    expect(tiers(moveChannelByStep(channels, 'channel:3', 'up'))).toEqual([['1', '3', '2']]);
    expect(moveChannelByStep(channels, 'channel:1', 'up')).toBe(channels);
    expect(moveChannelByStep(channels, 'channel:3', 'down')).toBe(channels);
  });

  it('拖到最前面或两档之间时单独成一档', () => {
    const channels = [channel('1'), channel('2'), channel('3', 1)];
    expect(tiers(applyChannelPriorityDrop(channels, 'channel:3', { kind: 'new_tier', insertAtBucketIndex: 0 }))).toEqual([['3'], ['1', '2']]);
    expect(tiers(applyChannelPriorityDrop(channels, 'channel:1', { kind: 'new_tier', insertAtBucketIndex: 1 }))).toEqual([['2'], ['1'], ['3']]);
  });
});

describe('通道状态', () => {
  const ok = { status: 'ok', expired: false } as const;

  it('先说需要处理的问题，再看服务端的判断', () => {
    const route = decided(candidate(1, { eligible: false, reason: '冷却中' }));
    const [item] = route.channels;
    expect(channelStatus(route, item!, undefined)).toEqual({ state: 'error', status: '连接已移除' });
    expect(channelStatus(route, item!, { status: 'error', expired: true })).toEqual({ state: 'error', status: '凭据已失效' });
    expect(channelStatus(route, { ...item!, on: false }, ok)).toEqual({ state: 'off', status: '已停用' });
    expect(channelStatus(route, item!, { status: 'off', expired: false })).toEqual({ state: 'off', status: '连接已停用' });
    expect(channelStatus(route, item!, ok)).toEqual({ state: 'warn', status: '冷却中' });
  });

  it('会话凭据失效时，指定了令牌的通道照常能用', () => {
    const expired = { status: 'error', expired: true } as const;
    const connections = new Map([['channel:1', expired as RouteConnection]]);
    const withToken = { ...decided(candidate(1)), channels: [channel('1', 0, { tokenId: 3 })] };
    expect(channelStatus(withToken, withToken.channels[0]!, expired)).toEqual({ state: 'on', status: '可用' });
    expect(channelStatus(withToken, { ...withToken.channels[0]!, on: false }, expired).status).toBe('已停用');
    expect(eligibleChannels({ ...withToken, decision: undefined }, connections)).toHaveLength(1);
    expect(eligibleChannels(routeOf(), connections)).toEqual([]);
  });

  it('最近失败过的通道仍可用，但要提醒', () => {
    const route = decided(candidate(1, { recentlyFailed: true }));
    expect(channelStatus(route, route.channels[0]!, ok)).toEqual({ state: 'warn', status: '最近失败过' });
    expect(eligibleChannels(route, new Map())).toHaveLength(1);
  });

  it.each(['round_robin', 'weighted'] as const)('%s 没有概率时按服务资格分配，最近失败但未被避开的通道仍然接单', (strategy) => {
    const route = decided(
      candidate(1, { probability: 0 }),
      candidate(2, { probability: 0, recentlyFailed: true, avoidedByRecentFailure: false }),
      candidate(3, { eligible: false, reason: '冷却中' }),
      candidate(4, { recentlyFailed: true, avoidedByRecentFailure: true }),
      candidate(5, { protocolDisposition: 'deferred' }),
      candidate(6, { eligible: false, reason: '站点状态=disabled' }),
      candidate(7, { avoidedByRecentFailure: true }),
    );
    route.strategy = strategy;
    route.channels = route.decision!.candidates.map(({ channelId }) => channel(String(channelId)));
    const connections = new Map(route.channels.map(({ connId }) => [
      connId, { ...ok, name: connId, site: connId } as RouteConnection,
    ]));
    const parts = splitOf(route, connections);
    expect(parts[1]).toMatchObject({ state: 'warn', status: '最近失败过' });
    expect(parts.map(({ percent }) => percent)).toEqual([50, 50, 0, 0, 0, 0, 0]);
  });

  it('刚启用连接或通道时，不再按启用之前的判断显示', () => {
    const connections = new Map([['channel:1', ok as RouteConnection]]);
    for (const reason of ['账号状态=disabled', '通道禁用', '通道禁用、账号状态=disabled']) {
      const route = decided(candidate(1, { eligible: false, reason }));
      expect(channelStatus(route, route.channels[0]!, ok).state).toBe('on');
      expect(eligibleChannels(route, connections)).toHaveLength(1);
    }
    const cooling = decided(candidate(1, { eligible: false, reason: '账号状态=disabled、冷却中' }));
    expect(channelStatus(cooling, cooling.channels[0]!, ok).status).toBe('冷却中');
    expect(eligibleChannels(cooling, connections)).toEqual([]);
  });

  it('草稿里的通道按预览编号找到对应的判断', () => {
    const route: RouteItem = {
      ...decided(candidate(-1, { eligible: false, reason: '站点状态=disabled' })),
      channels: [channel('7', 0, { id: 'draft-a' })],
      previewChannelIds: { [-1]: 'draft-a' },
    };
    expect(channelStatus(route, route.channels[0]!, ok).status).toBe('站点已停用');
  });

  it('停用的路由没有可用通道', () => {
    expect(eligibleChannels({ ...decided(candidate(1)), enabled: false }, new Map())).toEqual([]);
    expect(standingOf({ ...decided(candidate(1)), enabled: false })).toEqual({ eligibleCount: 0, availability: 'disabled' });
  });

  it('连接刚启用时已经能用，归类还按启用之前算', () => {
    const route = decided(candidate(1, { eligible: false, reason: '账号状态=disabled' }));
    const connections = new Map([['channel:1', ok as RouteConnection]]);
    expect(standingOf(route, connections)).toEqual({ eligibleCount: 1, availability: 'ready' });
    expect(standingOf(route)).toEqual({ eligibleCount: 0, availability: 'blocked' });
  });

  it.each([
    [3, 3, true, '3 条通道'],
    [3, 0, true, '没有可用通道'],
    [3, 2, true, '2 / 3 条通道可用'],
    [3, 0, false, '3 条通道'],
  ])('%i 条里 %i 条可用，启用=%s：%s', (total, eligible, enabled, text) => {
    expect(channelSummary(total, eligible, enabled)).toBe(text);
  });

  it.each([
    ['账号状态=expired', '凭据已失效'],
    ['账号状态=disabled、冷却中', '连接已停用、冷却中'],
    ['站点状态=disabled', '站点已停用'],
    ['来源模型不匹配=model-b、通道禁用', '模型不匹配、通道已停用'],
    ['稳定优先（轮询顺位=P0，评分占比≈50%）', '稳定优先（轮到第 1 位，评分占比≈50%）'],
  ])('原因“%s”写成“%s”', (reason, text) => {
    expect(explainReason(reason)).toBe(text);
  });
});

describe('清除冷却', () => {
  const now = Date.parse('2026-01-01T00:00:00Z');
  const connections = (cooldownUntil: string | null) =>
    new Map([['channel:1', { record: { cooldownUntil } } as RouteConnection]]);

  it('正在冷却、最近失败或被避开的通道都可以清除', () => {
    expect(hasCooldown(decided(candidate(1, { recentlyFailed: true })), new Map(), now)).toBe(true);
    expect(hasCooldown(decided(candidate(1, { avoidedByRecentFailure: true })), new Map(), now)).toBe(true);
    expect(hasCooldown(decided(candidate(1, { reason: '冷却中' })), new Map(), now)).toBe(true);
    expect(hasCooldown(routeOf(), connections('2026-01-01T00:05:00Z'), now)).toBe(true);
  });

  it('冷却已经结束时没有可清除的内容', () => {
    expect(hasCooldown(decided(candidate(1)), connections('2025-12-31T23:59:00Z'), now)).toBe(false);
    expect(hasCooldown(routeOf(), connections(null), now)).toBe(false);
  });
});

describe('路由内容', () => {
  it('按匹配方式分成三类', () => {
    expect(routeKind({ routeMode: 'pattern', modelId: 'model-a' })).toBe('model');
    expect(routeKind({ routeMode: 'pattern', modelId: 'model-*' })).toBe('rule');
    expect(routeKind({ routeMode: 'pattern', modelId: 're:^model' })).toBe('rule');
    expect(routeKind({ routeMode: 'explicit_group', modelId: 'any' })).toBe('group');
  });

  it('有令牌时写令牌名，来源模型和路由不同时才写模型', () => {
    expect(channelName({ modelId: 'model-a' }, { name: '连接', sourceModel: 'model-a' })).toBe('连接');
    expect(channelName({ modelId: 'model-a' }, { name: '连接', token: '令牌', sourceModel: 'model-a' })).toBe('连接 令牌');
    expect(channelName({ modelId: 'fast' }, { name: '连接', token: null, sourceModel: 'model-a' })).toBe('连接 model-a');
  });

  it('缺少必填内容时说明缺什么', () => {
    for (const modelId of [' ', 're:', 're: ']) {
      expect(validateRoute(routeOf({ modelId }))).toEqual({ field: 'model', message: '请选择模型，或填写匹配规则' });
    }
    expect(validateRoute(routeOf({ routeMode: 'explicit_group', name: '' }))).toEqual({ field: 'name', message: '请填写对外模型名' });
    expect(validateRoute(routeOf({ routeMode: 'explicit_group', name: 'fast' }))).toEqual({ field: 'sources', message: '请至少勾选一条要合并的路由' });
    expect(validateRoute(routeOf({ routeMode: 'explicit_group', name: 'fast', sourceRouteIds: [2] }))).toBeNull();
    expect(validateRoute(routeOf())).toBeNull();
  });

  it('没有读到图标设置时不提交，避免清掉原来的图标', () => {
    expect(routePayload(routeOf())).not.toHaveProperty('displayIcon');
    expect(routePayload(routeOf({ displayIcon: null }))).toHaveProperty('displayIcon', null);
  });
});
