import { act, create, type ReactTestRenderer } from 'react-test-renderer';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ToastProvider } from '../components/Toast.js';
import Dashboard from './Dashboard.js';

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    getDashboardSnapshot: vi.fn(),
    getDashboardInsights: vi.fn(),
    getSiteSnapshot: vi.fn(),
  },
}));
vi.mock('../api.js', () => ({ api: apiMock }));

describe('Dashboard snapshot status', () => {
  let root: ReactTestRenderer | undefined;
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-04T00:00:00Z'));
    vi.stubGlobal('document', {
      visibilityState: 'visible',
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      getElementById: vi.fn(() => null),
    });
    apiMock.getDashboardInsights.mockResolvedValue({});
    apiMock.getSiteSnapshot.mockResolvedValue({ distribution: [], trend: [], sites: [] });
    apiMock.getDashboardSnapshot.mockImplementation(async () => ({
      generatedAt: new Date().toISOString(),
      totalBalance: 0, totalUsed: 0, todaySpend: 0, todayReward: 0,
      activeAccounts: 0, totalAccounts: 0,
      todayCheckin: { success: 0, failed: 0, total: 0 },
      proxy24h: { success: 1, failed: 0, total: 1, totalTokens: 10 },
      performance: { windowSeconds: 60, requestsPerMinute: 1, tokensPerMinute: 10 },
    }));
  });
  afterEach(() => {
    act(() => root?.unmount());
    vi.unstubAllGlobals();
    vi.useRealTimers();
    vi.resetAllMocks();
  });

  it('shows unknown immediately on a failed poll and recovers after a fresh response', async () => {
    await act(async () => {
      root = create(<ToastProvider><Dashboard /></ToastProvider>);
    });
    const status = () => root!.root.findByProps({ className: 'pi-status' }).props['data-pi-state'];
    expect(status()).toBe('idle');

    apiMock.getDashboardSnapshot.mockRejectedValueOnce(new Error('offline'));
    await act(async () => { await vi.advanceTimersByTimeAsync(30_000); });
    expect(status()).toBe('unknown');
    expect(JSON.stringify(root!.toJSON())).toContain('读取仪表盘失败');

    await act(async () => { await vi.advanceTimersByTimeAsync(30_000); });
    expect(status()).toBe('idle');
  });

  it.each(['failure', 'success'])('ignores an older initial %s after a newer polling response', async (outcome) => {
    const read = apiMock.getDashboardSnapshot.getMockImplementation()!;
    let resolveOld!: (value: unknown) => void;
    let rejectOld!: (error: Error) => void;
    apiMock.getDashboardSnapshot.mockImplementationOnce(() => new Promise((resolve, reject) => {
      resolveOld = resolve;
      rejectOld = reject;
    }));
    await act(async () => { root = create(<ToastProvider><Dashboard /></ToastProvider>); });
    expect(apiMock.getDashboardSnapshot).toHaveBeenCalledTimes(2);
    await act(async () => {
      if (outcome === 'failure') rejectOld(new Error('old error'));
      else resolveOld({ ...await read(), generatedAt: '2025-01-01T00:00:00Z' });
    });
    expect(root!.root.findByProps({ className: 'pi-status' }).props['data-pi-state']).toBe('idle');
    expect(JSON.stringify(root!.toJSON())).not.toContain('old error');
  });
  it('shows the load-error view when the initial poll fails before the superseded load', async () => {
    const read = apiMock.getDashboardSnapshot.getMockImplementation()!;
    let finishLoad!: (value: unknown) => void;
    apiMock.getDashboardSnapshot.mockImplementationOnce(() => new Promise(resolve => { finishLoad = resolve; }))
      .mockRejectedValueOnce(new Error('initial poll offline'));
    await act(async () => { root = create(<ToastProvider><Dashboard /></ToastProvider>); });
    await act(async () => { finishLoad(await read()); });
    expect(JSON.stringify(root!.toJSON())).toContain('加载失败');
    expect(JSON.stringify(root!.toJSON())).toContain('initial poll offline');
    await act(async () => { await vi.advanceTimersByTimeAsync(30_000); });
    expect(root!.root.findByProps({ className: 'pi-status' }).props['data-pi-state']).toBe('idle');
    expect(JSON.stringify(root!.toJSON())).not.toContain('initial poll offline');
  });
  it('keeps a newer manual refresh busy when an older initial load finishes', async () => {
    const read = apiMock.getDashboardSnapshot.getMockImplementation()!;
    let finishInitial!: (value: unknown) => void;
    let finishRefresh!: (value: unknown) => void;
    apiMock.getDashboardSnapshot.mockImplementationOnce(() => new Promise(resolve => { finishInitial = resolve; }));
    await act(async () => { root = create(<ToastProvider><Dashboard /></ToastProvider>); });
    apiMock.getDashboardSnapshot.mockImplementationOnce(() => new Promise(resolve => { finishRefresh = resolve; }));
    const refresh = () => root!.root.findByProps({ 'aria-label': '刷新' });
    await act(async () => { refresh().props.onClick(); });
    expect(refresh().props.disabled).toBe(true);
    await act(async () => { finishInitial(await read()); });
    expect(refresh().props.disabled).toBe(true);
    await act(async () => { finishRefresh(await read()); });
    expect(refresh().props.disabled).toBe(false);
  });
  it('keeps the skeleton when the initial load is superseded by an unfinished poll', async () => {
    const read = apiMock.getDashboardSnapshot.getMockImplementation()!;
    let finishPoll!: (value: unknown) => void;
    apiMock.getDashboardSnapshot.mockImplementationOnce(read)
      .mockImplementationOnce(() => new Promise(resolve => { finishPoll = resolve; }));
    await act(async () => { root = create(<ToastProvider><Dashboard /></ToastProvider>); });
    expect(root!.root.findAllByProps({ className: 'skeleton' }).length).toBeGreaterThan(0);
    expect(root!.root.findAllByProps({ 'aria-label': '刷新' })).toHaveLength(0);
    await act(async () => { finishPoll(await read()); });
    expect(root!.root.findByProps({ className: 'pi-status' }).props['data-pi-state']).toBe('idle');
  });
  it('lets a slow poll finish without interval or visibility changes superseding it', async () => {
    const read = apiMock.getDashboardSnapshot.getMockImplementation()!;
    let finishPoll!: (value: unknown) => void;
    apiMock.getDashboardSnapshot.mockImplementationOnce(read)
      .mockImplementationOnce(() => new Promise(resolve => { finishPoll = resolve; }));
    await act(async () => { root = create(<ToastProvider><Dashboard /></ToastProvider>); });
    const visibilityChange = vi.mocked(document.addEventListener).mock.calls
      .find(([event]) => event === 'visibilitychange')![1] as () => void;
    await act(async () => {
      await vi.advanceTimersByTimeAsync(90_000);
      visibilityChange();
    });
    expect(apiMock.getDashboardSnapshot).toHaveBeenCalledTimes(2);
    await act(async () => { finishPoll(await read()); });
    expect(root!.root.findByProps({ className: 'pi-status' }).props['data-pi-state']).toBe('idle');
    await act(async () => { await vi.advanceTimersByTimeAsync(30_000); });
    expect(apiMock.getDashboardSnapshot).toHaveBeenCalledTimes(3);
  });
  it('releases the poll after a body timeout and recovers on the next interval', async () => {
    const read = apiMock.getDashboardSnapshot.getMockImplementation()!;
    apiMock.getDashboardSnapshot.mockImplementationOnce(read)
      .mockImplementationOnce(() => new Promise((_, reject) => {
        setTimeout(() => reject(new Error('请求超时（30s）')), 30_000);
      }));
    await act(async () => { root = create(<ToastProvider><Dashboard /></ToastProvider>); });
    await act(async () => { await vi.advanceTimersByTimeAsync(30_000); });
    expect(apiMock.getDashboardSnapshot).toHaveBeenCalledTimes(3);
    expect(root!.root.findByProps({ className: 'pi-status' }).props['data-pi-state']).toBe('idle');
    await act(async () => { await vi.advanceTimersByTimeAsync(30_000); });
    expect(apiMock.getDashboardSnapshot).toHaveBeenCalledTimes(4);
  });
});
