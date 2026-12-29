// @vitest-environment jsdom
import { AnimatePresence, usePresence } from 'motion/react';
import { act, cleanup, render, renderHook } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { api, type RouteDraftPreview } from '../../../../api';
import { deferred } from '../../../../test-utils/deferred';
import { routeDecision } from '@/demo/fixtures/routeDecisions';
import { channel as savedChannel } from '@/testing/records';
import { buildDraftNewRoute, candidateOf, type RouteChannel } from './routePresentation';
import { useRoutePreview } from './useRoutePreview';
import { weightsFor } from './weights';

const channel = (id: string, weight: number): RouteChannel => ({
  id,
  connId: `channel:${id}`,
  accountId: Number(id),
  tokenId: null,
  oauthRouteUnitId: null,
  sourceModel: 'model-a',
  weight,
  priority: 0,
  sortOrder: 0,
  on: true,
});
const connById = new Map();
const settled = async () => {};

function Draft({ weight }: { weight: number }) {
  // 和抽屉一样，退场播完之前还留在页面上。
  usePresence();
  useRoutePreview({
    route: { ...buildDraftNewRoute('model-a'), channels: [channel('1', weight), channel('2', 10)] },
    model: 'model-a',
    connById,
    data: null,
    settled,
  });
  return <p>正在编辑</p>;
}

const Host = ({ weight, open = true }: { weight: number; open?: boolean }) => (
  <AnimatePresence>{open && <Draft key="draft" weight={weight} />}</AnimatePresence>
);

const ANSWER = {
  success: true,
  snapshotAt: '2026-01-01T00:00:00Z',
  iterations: 1,
  counts: {},
  decision: { requestedModel: 'model-a', actualModel: 'model-a', matched: true, summary: [], candidates: [] },
  channelIds: {},
};

const decisionOf = ({ route, model }: RouteDraftPreview) => routeDecision({
  modelPattern: model, routingStrategy: route.routingStrategy ?? 'weighted',
  channels: route.channels.map((entry) => savedChannel({ ...entry, id: Number(entry.id) })),
});

beforeEach(() => {
  vi.useFakeTimers();
});
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
});
const pass = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms));

function expectNoPreview(preview: ReturnType<typeof useRoutePreview>) {
  expect(preview.route.decision).toBeUndefined();
  expect(preview.route.previewChannelIds).toBeUndefined();
  expect(preview.mixOf(preview.route.channels)).toBeNull();
  expect(preview.rates.size).toBe(0);
  expect(preview.unavailable).toBe(false);
}

it('指定协议下换令牌后计算失败，重试成功前不沿用旧令牌或列表的选路依据', async () => {
  const route = {
    ...buildDraftNewRoute('model-a'),
    decision: { ...ANSWER.decision, summary: ['列表快照'] },
  };
  const decision = routeDecision({
    modelPattern: route.modelId, routingStrategy: 'weighted',
    channels: [savedChannel({ id: -1, enabled: false }), savedChannel({ id: -2 })],
  });
  decision.summary = ['按令牌 1 计算'];
  decision.candidates[0]!.reason = '令牌 1 已停用';
  const preview = vi.spyOn(api.routes, 'preview')
    .mockResolvedValueOnce({ ...ANSWER, decision, channelIds: { [-1]: '1', [-2]: '2' } })
    .mockRejectedValueOnce(new Error('计算失败'))
    .mockResolvedValueOnce({ ...ANSWER, decision: { ...ANSWER.decision, summary: ['按令牌 2 计算'] } });
  const { result, rerender } = renderHook((tokenId: number) => useRoutePreview({
    route: { ...route, channels: [{ ...channel('1', 10), tokenId }, channel('2', 10)] },
    model: route.modelId, protocol: 'chat', connById, data: null, settled,
  }), { initialProps: 1 });
  const firstReason = () => candidateOf(result.current.route, result.current.route.channels[0]!)?.reason;
  expectNoPreview(result.current);
  await pass(0);
  expect(result.current.route.decision?.summary).toEqual(['按令牌 1 计算']);
  expect(firstReason()).toBe('令牌 1 已停用');
  expect(result.current.rates.size).toBe(1);

  rerender(2);
  expectNoPreview(result.current);
  await pass(1_000);
  expect(result.current.error).toEqual(new Error('计算失败'));
  expectNoPreview(result.current);
  expect(firstReason()).toBeUndefined();
  act(() => result.current.retry());
  expectNoPreview(result.current);
  await pass(1_000);
  expect(preview.mock.calls.map(([body]) => body.route.channels[0]!.tokenId)).toEqual([1, 2, 2]);
  expect(result.current.error).toBeUndefined();
  expect(result.current.route.decision?.summary).toEqual(['按令牌 2 计算']);
  expect(route.decision.summary).toEqual(['列表快照']);
});

it('换模型立即清除判断，旧响应晚到或没有可预览的模型、通道时也不恢复', async () => {
  const channels = [channel('1', 10), channel('2', 10)];
  const route = { ...buildDraftNewRoute('model-*'), channels, decision: ANSWER.decision };
  const slow = deferred<void>();
  const preview = vi.spyOn(api.routes, 'preview').mockImplementation(async ({ model }) => {
    if (model === 'model-b') await slow.promise;
    return { ...ANSWER, decision: { ...ANSWER.decision, requestedModel: model, summary: [model] } };
  });
  const { result, rerender } = renderHook(({ model, channels }) => useRoutePreview({
    route: { ...route, channels }, model, protocol: 'messages', connById, data: null, settled,
  }), { initialProps: { model: 'model-a', channels } });
  await pass(0);
  expect(result.current.route.decision?.summary).toEqual(['model-a']);
  rerender({ model: 'model-b', channels });
  expectNoPreview(result.current);
  await pass(1_000);
  expectNoPreview(result.current);
  rerender({ model: 'model-c', channels });
  await pass(1_000);
  await act(async () => slow.resolve());
  expect(result.current.route.decision?.summary).toEqual(['model-c']);
  rerender({ model: '', channels });
  expectNoPreview(result.current);
  await pass(1_000);
  rerender({ model: 'model-c', channels: [] });
  expectNoPreview(result.current);
  await pass(1_000);
  expect(preview.mock.calls.map(([body]) => body.model)).toEqual(['model-a', 'model-b', 'model-c']);
});

it('未指定协议时，匹配规则的列表快照也不能当作单个模型的判断', async () => {
  const route = { ...buildDraftNewRoute('model-*'), channels: [channel('1', 10)], decision: ANSWER.decision };
  vi.spyOn(api.routes, 'preview').mockRejectedValue(new Error('计算失败'));
  const { result } = renderHook(() => useRoutePreview({ route, model: 'model-a', connById, data: null, settled }));
  expect(result.current.route.decision).toBeUndefined();
  await pass(0);
  expect(result.current.error).toEqual(new Error('计算失败'));
  expect(result.current.route.decision).toBeUndefined();
});

it('只改权重时按已知倍率即时估算，计算失败和重试都不用重算备用档', async () => {
  const channels = ['1', '2', '3', '4'].map((id, index) => ({ ...channel(id, 10), priority: index < 2 ? 0 : 1 }));
  const route = { ...buildDraftNewRoute('model-a'), channels };
  const preview = vi.spyOn(api.routes, 'preview').mockImplementation(async (body) => {
    const decision = decisionOf(body);
    if (body.route.channels[0]!.enabled && body.route.channels[0]!.weight === 10) {
      decision.candidates[0]!.reason = '按权重随机（概率≈25%）';
      decision.candidates[0]!.probability = 25;
      decision.candidates[1]!.probability = 75;
    }
    return { ...ANSWER, decision };
  });
  const { result, rerender } = renderHook((draft) => useRoutePreview({
    route: draft, model: draft.modelId, protocol: 'chat', connById, data: null, settled,
  }), { initialProps: route });
  const mix = () => Object.fromEntries(result.current.mixOf(result.current.route.channels.slice(0, 2))!);
  await pass(0);
  expect(mix()).toEqual({ 1: 25, 2: 75 });
  expect(preview).toHaveBeenCalledTimes(2);
  preview.mockRejectedValueOnce(new Error('计算失败'));
  rerender({ ...route, channels: [channel('1', 50), ...channels.slice(1)] });
  expect(mix()).toEqual({ 1: 50, 2: 50 });
  expect(result.current.route.decision).toBeUndefined();
  await pass(1_000);
  expect(result.current.error).toEqual(new Error('计算失败'));
  expect(mix()).toEqual({ 1: 50, 2: 50 });
  expect(result.current.route.decision).toBeUndefined();
  act(() => result.current.retry());
  await pass(1_000);
  expect(result.current.error).toBeUndefined();
  expect(result.current.rates.size).toBe(4);
  expect(preview).toHaveBeenCalledTimes(4);
});

it('换协议后主档和备用档都重算，失败或旧请求晚到也不带回之前的判断', async () => {
  const channels = [channel('1', 10), { ...channel('2', 10), priority: 1 }, { ...channel('3', 30), priority: 1 }];
  const route = { ...buildDraftNewRoute('model-a'), channels, decision: ANSWER.decision };
  const slow = deferred<void>();
  const preview = vi.spyOn(api.routes, 'preview').mockImplementation(async (body) => {
    if (body.protocol === 'messages') await slow.promise;
    if (body.protocol === 'responses') throw new Error('计算失败');
    return { ...ANSWER, decision: decisionOf(body) };
  });
  const { result, rerender } = renderHook((protocol: RouteDraftPreview['protocol']) =>
    useRoutePreview({ route, model: route.modelId, protocol, connById, data: null, settled }),
  );
  await pass(0);
  expect(result.current.rates.size).toBe(3);
  rerender('messages');
  expect(result.current.guessing).toBe(true);
  expectNoPreview(result.current);
  await pass(1_000);
  expect(preview.mock.calls.map(([body]) => body.protocol)).toEqual([undefined, undefined, 'messages', 'messages']);

  rerender('responses');
  await pass(1_000);
  expect(preview.mock.calls[2]![1]!.signal?.aborted).toBe(true);
  await act(async () => slow.resolve());
  expect(result.current.error).toEqual(new Error('计算失败'));
  expectNoPreview(result.current);
  rerender(undefined);
  await pass(1_000);
  expect(preview.mock.calls.at(-1)![0]).not.toHaveProperty('protocol');
  expect(result.current.error).toBeUndefined();
  expect(result.current.guessing).toBe(false);
  expect(result.current.rates.size).toBe(3);
});

it('可用通道的概率被舍入为零时保留 0 / 100，不把零当作反推权重的倍率', async () => {
  const channels = [channel('1', 10), channel('2', 10)];
  const route = { ...buildDraftNewRoute('model-a'), channels };
  const decision = routeDecision({
    modelPattern: route.modelId, routingStrategy: 'weighted',
    channels: [savedChannel({ id: -1 }), savedChannel({ id: -2 })],
  });
  decision.candidates[0]!.probability = 0;
  decision.candidates[1]!.probability = 100;
  vi.spyOn(api.routes, 'preview').mockResolvedValue({
    ...ANSWER, decision, channelIds: { [-1]: '1', [-2]: '2' },
  });
  const { result } = renderHook(() => useRoutePreview({ route, model: route.modelId, connById, data: null, settled }));
  expect(Object.fromEntries(result.current.mixOf(channels)!)).toEqual({ 1: 50, 2: 50 });
  await pass(0);
  expect(Object.fromEntries(result.current.mixOf(channels)!)).toEqual({ 1: 0, 2: 100 });
  expect(result.current.rates).toEqual(new Map([['2', 1]]));
  const weights = weightsFor(channels, result.current.rates, new Map([['1', 25]]));
  expect([...weights.values()].every(Number.isSafeInteger)).toBe(true);
});

it('未指定协议时打开精确路由，保留列表里的零占比并立即请求预览', async () => {
  const channels = [channel('1', 10), channel('2', 10)];
  const decision = routeDecision({
    modelPattern: 'model-a', routingStrategy: 'weighted', channels: [savedChannel({ id: 1 }), savedChannel({ id: 2 })],
  });
  decision.candidates[0]!.probability = 0;
  decision.candidates[1]!.probability = 100;
  const route = { ...buildDraftNewRoute('model-a'), channels, decision };
  vi.spyOn(api.routes, 'preview').mockImplementation(async (body) => ({ ...ANSWER, decision: decisionOf(body) }));
  const { result } = renderHook(() => useRoutePreview({ route, model: route.modelId, connById, data: null, settled }));
  expect(Object.fromEntries(result.current.mixOf(channels)!)).toEqual({ 1: 0, 2: 100 });
  await pass(0);
  expect(Object.fromEntries(result.current.mixOf(channels)!)).toEqual({ 1: 50, 2: 50 });
});

it('未评估、冷却或刚失败被避让的通道都不会被记成倍率为零', async () => {
  const channels = ['1', '2', '3', '4'].map((id) => channel(id, 10));
  const route = { ...buildDraftNewRoute('model-a'), channels };
  const decision = routeDecision({
    modelPattern: route.modelId, routingStrategy: 'weighted',
    channels: [1, 2, 3].map((id) => savedChannel({ id })),
  });
  Object.assign(decision.candidates[0]!, { eligible: false, reason: '冷却中', probability: 0 });
  Object.assign(decision.candidates[1]!, { avoidedByRecentFailure: true, recentlyFailed: true, probability: 0 });
  decision.candidates[2]!.probability = 100;
  vi.spyOn(api.routes, 'preview').mockResolvedValue({ ...ANSWER, decision });
  const { result, rerender } = renderHook((draft) => useRoutePreview({
    route: draft, model: route.modelId, connById, data: null, settled,
  }), { initialProps: route });
  await pass(0);
  expect(result.current.rates).toEqual(new Map([['3', 1]]));
  expect(Object.fromEntries(result.current.mixOf(channels.slice(2))!)).toEqual({ 3: 50, 4: 50 });
  // 只改权重不会让冷却或被避让的通道重新参与分配。
  rerender({ ...route, channels: [...channels.slice(0, 3), channel('4', 30)] });
  expect(candidateOf(result.current.route, channels[0]!)?.reason).toBe('冷却中');
  expect(candidateOf(result.current.route, channels[1]!)?.avoidedByRecentFailure).toBe(true);
  expect(result.current.route.decision?.summary).toEqual([]);
});

it('只在服务端实际评估的档位认定零概率，保留备用档单独算出的占比', async () => {
  const channels = [channel('1', 10), channel('2', 10), channel('3', 10)]
    .map((entry, index) => ({ ...entry, priority: index === 0 ? 0 : 1 }));
  const route = { ...buildDraftNewRoute('model-a'), channels };
  vi.spyOn(api.routes, 'preview').mockImplementation(async (body) => {
    const decision = decisionOf(body);
    if (!body.route.channels[0]!.enabled) {
      decision.candidates[1]!.probability = 0;
      decision.candidates[2]!.probability = 100;
    }
    return { ...ANSWER, decision };
  });
  const { result, rerender } = renderHook((draft) => useRoutePreview({
    route: draft, model: route.modelId, connById, data: null, settled,
  }), { initialProps: route });
  await pass(0);
  expect(Object.fromEntries(result.current.mixOf(channels.slice(0, 1))!)).toEqual({ 1: 100 });
  expect(Object.fromEntries(result.current.mixOf(channels.slice(1))!)).toEqual({ 2: 0, 3: 100 });
  expect(result.current.rates).toEqual(new Map([['1', 1], ['3', 1]]));
  rerender({ ...route, channels: [channel('1', 30), ...channels.slice(1)] });
  await pass(1_000);
  expect(Object.fromEntries(result.current.mixOf(channels.slice(1))!)).toEqual({ 2: 0, 3: 100 });
});

it('连着改只算最后一次；抽屉开始关上时，还没发出的不再发', async () => {
  const previewRoute = vi.spyOn(api.routes, 'preview').mockResolvedValue(ANSWER);
  const view = render(<Host weight={10} />);
  await pass(0);
  expect(previewRoute).toHaveBeenCalledTimes(1);
  view.rerender(<Host weight={20} />);
  await pass(100);
  view.rerender(<Host weight={30} />);
  await pass(1_000);
  expect(previewRoute.mock.calls.map(([{ route }]) => route.channels[0]?.weight)).toEqual([10, 30]);
  view.rerender(<Host weight={40} />);
  view.rerender(<Host weight={40} open={false} />);
  await pass(1_000);
  expect(view.getByText('正在编辑')).toBeTruthy();
  expect(previewRoute).toHaveBeenCalledTimes(2);
});

it('正在算的时候关上抽屉，请求随之取消', async () => {
  let signal: AbortSignal | null | undefined;
  vi.spyOn(api.routes, 'preview').mockImplementation((_draft, options) => {
    signal = options?.signal;
    return new Promise(() => {});
  });
  const view = render(<Host weight={10} />);
  await pass(0);
  expect(signal?.aborted).toBe(false);
  view.rerender(<Host weight={10} open={false} />);
  expect(view.getByText('正在编辑')).toBeTruthy();
  expect(signal?.aborted).toBe(true);
});
