// @vitest-environment jsdom
import { AnimatePresence, usePresence } from 'motion/react';
import { act, cleanup, render } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { api } from '../../../../api';
import { buildDraftNewRoute, type RouteChannel } from './routePresentation';
import { useRoutePreview } from './useRoutePreview';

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
