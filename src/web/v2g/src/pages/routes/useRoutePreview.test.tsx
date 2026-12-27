// @vitest-environment jsdom
import { AnimatePresence, usePresence } from 'motion/react';
import { act, cleanup, render, renderHook } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { api, type RouteDraftPreview } from '../../../../api';
import { deferred } from '../../../../test-utils/deferred';
import { routeDecision } from '@/demo/routing';
import { channel as savedChannel } from '@/testing/records';
import { buildDraftNewRoute, type RouteChannel } from './routePresentation';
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

beforeEach(() => {
  vi.useFakeTimers();
});
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
});
const pass = (ms: number) => act(() => vi.advanceTimersByTimeAsync(ms));

it('换协议后主档和备用档都重算，失败或旧请求晚到也不带回之前的判断', async () => {
  const channels = [channel('1', 10), { ...channel('2', 10), priority: 1 }, { ...channel('3', 30), priority: 1 }];
  const route = { ...buildDraftNewRoute('model-a'), channels, decision: ANSWER.decision };
  const slow = deferred<void>();
  const preview = vi.spyOn(api, 'previewRoute').mockImplementation(async ({ protocol, route: draft }) => {
    if (protocol === 'messages') await slow.promise;
    if (protocol === 'responses') throw new Error('计算失败');
    const decision = routeDecision({
      modelPattern: route.modelId, routingStrategy: 'weighted',
      channels: draft.channels.map((entry) => savedChannel({ ...entry, id: Number(entry.id) })),
    });
    return { ...ANSWER, decision };
  });
  const { result, rerender } = renderHook((protocol: RouteDraftPreview['protocol']) =>
    useRoutePreview({ route, model: route.modelId, protocol, connById, data: null, settled }),
  );
  await pass(0);
  expect(result.current.rates.size).toBe(3);
  rerender('messages');
  expect(result.current.guessing).toBe(true);
  expect(result.current.route.decision).toBeUndefined();
  expect(result.current.route.previewChannelIds).toBeUndefined();
  expect(result.current.mixOf(channels.slice(1))).toBeNull();
  expect(result.current.rates.size).toBe(0);
  await pass(1_000);
  expect(preview.mock.calls.map(([body]) => body.protocol)).toEqual([undefined, undefined, 'messages', 'messages']);

  rerender('responses');
  await pass(1_000);
  expect(preview.mock.calls[2]![1]!.signal?.aborted).toBe(true);
  await act(async () => slow.resolve());
  expect(result.current.error).toEqual(new Error('计算失败'));
  expect(result.current.route.decision).toBeUndefined();
  expect(result.current.mixOf(channels.slice(1))).toBeNull();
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
  vi.spyOn(api, 'previewRoute').mockResolvedValue({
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
  vi.spyOn(api, 'previewRoute').mockResolvedValue({ ...ANSWER, decision });
  const { result } = renderHook(() => useRoutePreview({ route, model: route.modelId, connById, data: null, settled }));
  await pass(0);
  expect(result.current.rates).toEqual(new Map([['3', 1]]));
  expect(Object.fromEntries(result.current.mixOf(channels.slice(2))!)).toEqual({ 3: 50, 4: 50 });
});

it('只在服务端实际评估的档位认定零概率，保留备用档单独算出的占比', async () => {
  const channels = [channel('1', 10), channel('2', 10), channel('3', 10)]
    .map((entry, index) => ({ ...entry, priority: index === 0 ? 0 : 1 }));
  const route = { ...buildDraftNewRoute('model-a'), channels };
  vi.spyOn(api, 'previewRoute').mockImplementation(async ({ route: draft }) => {
    const decision = routeDecision({
      modelPattern: route.modelId, routingStrategy: 'weighted',
      channels: draft.channels.map((entry) => savedChannel({ ...entry, id: Number(entry.id) })),
    });
    if (!draft.channels[0]!.enabled) {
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
  const previewRoute = vi.spyOn(api, 'previewRoute').mockResolvedValue(ANSWER);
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
  vi.spyOn(api, 'previewRoute').mockImplementation((_draft, options) => {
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
