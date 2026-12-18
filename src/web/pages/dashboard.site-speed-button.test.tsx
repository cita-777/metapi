import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from 'vitest';
import { act, create } from 'react-test-renderer';
import { collectText, flushMicrotasks } from '../test-utils/renderer.js';
import { ToastProvider } from '../components/Toast.js';
import Dashboard from './Dashboard.js';
import { installDashboardSnapshotCompat } from '../test-utils/testApiCompat.js';

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    getDashboard: vi.fn(),
    getDashboardSnapshot: vi.fn(),
    getDashboardInsights: vi.fn(),
    getSiteSnapshot: vi.fn(),
    getSiteDistribution: vi.fn(),
    getSiteTrend: vi.fn(),
    getSites: vi.fn(),
  },
}));

vi.mock('../api.js', () => ({
  api: apiMock,
}));

describe('Dashboard site speed buttons', () => {
  const originalDocument = globalThis.document;
  const originalFetch = globalThis.fetch;

  beforeEach(() => {
    vi.clearAllMocks();
    installDashboardSnapshotCompat(apiMock);
    apiMock.getDashboard.mockResolvedValue({
      totalBalance: 0,
      totalUsed: 0,
      todaySpend: 0,
      todayReward: 0,
      activeAccounts: 0,
      totalAccounts: 0,
      todayCheckin: { success: 0, total: 0 },
      proxy24h: { success: 0, total: 0, totalTokens: 0 },
      modelAnalysis: null,
    });
    apiMock.getSiteDistribution.mockResolvedValue({ distribution: [] });
    apiMock.getSiteTrend.mockResolvedValue({ trend: [] });
    apiMock.getSites.mockResolvedValue([
      { id: 1, name: 'Demo Site', url: 'https://example.com', status: 'active' },
    ]);

    globalThis.document = {
      visibilityState: 'visible',
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      getElementById: vi.fn(() => null),
    } as unknown as Document;
    globalThis.fetch = vi.fn().mockResolvedValue({ ok: true }) as unknown as typeof fetch;
  });

  afterEach(() => {
    vi.clearAllMocks();
    globalThis.document = originalDocument;
    globalThis.fetch = originalFetch;
  });

  async function renderDashboard() {
    let root!: WebTestRenderer;
    await act(async () => {
      root = create(<ToastProvider><Dashboard /></ToastProvider>);
    });
    onTestFinished(async () => { await act(async () => root.unmount()); });
    const button = (text: string) => root.root.find((node) => (
      node.type === 'button' && collectText(node).trim() === text
    ));
    return { root, button };
  }

  it('keeps the 30-day snapshot when the initial 7-day request resolves late', async () => {
    const snapshot = (name: string) => ({
      distribution: [], trend: [], sites: [{ id: 1, name, url: '/site' }],
    });
    let finishWeek!: (value: ReturnType<typeof snapshot>) => void;
    apiMock.getSiteSnapshot
      .mockImplementationOnce(() => new Promise((resolve) => { finishWeek = resolve; }))
      .mockResolvedValueOnce(snapshot('月度站点'));
    const { root, button } = await renderDashboard();
    const weekSignal = apiMock.getSiteSnapshot.mock.calls[0][2].signal;
    await act(async () => { button('30天').props.onClick(); });
    expect(apiMock.getSiteSnapshot.mock.calls.map(([days]) => days)).toEqual([7, 30]);
    expect(weekSignal.aborted).toBe(true);
    expect(collectText(root.root)).toContain('月度站点');
    await act(async () => { finishWeek(snapshot('过期站点')); });
    expect(collectText(root.root)).toContain('月度站点');
    expect(collectText(root.root)).not.toContain('过期站点');
  });

  it('cancels the previous batch and displays the replacement result for each site', async () => {
    apiMock.getSites.mockResolvedValue([
      { id: 1, name: 'A', url: '/a' }, { id: 2, name: 'B', url: '/b' },
    ]);
    const fetch = vi.mocked(globalThis.fetch);
    fetch.mockImplementationOnce(() => new Promise(() => {}))
      .mockImplementationOnce(() => new Promise(() => {}))
      .mockRejectedValueOnce(new Error('offline'));
    const { root, button } = await renderDashboard();
    await act(async () => { void button('一键测速').props.onClick(); });
    await act(async () => { await button('一键测速').props.onClick(); });
    expect(fetch).toHaveBeenCalledTimes(4);
    for (const [, options] of fetch.mock.calls.slice(0, 2)) expect(options?.signal?.aborted).toBe(true);
    expect(button('失败')).toBeDefined();
    expect(collectText(root.root)).toMatch(/\d+ms/);
    expect(collectText(root.root).match(/全部测速完成/g)).toHaveLength(1);
  });

  it('cancels probes and stats on unmount and ignores late completions', async () => {
    const { root, button } = await renderDashboard();
    let finishProbe!: (response: Response) => void;
    let finishStats!: (snapshot: unknown) => void;
    const fetch = vi.mocked(globalThis.fetch);
    fetch.mockImplementationOnce(() => new Promise((resolve) => { finishProbe = resolve; }));
    apiMock.getSiteSnapshot.mockImplementationOnce(() => new Promise((resolve) => { finishStats = resolve; }));
    await act(async () => {
      void button('一键测速').props.onClick();
      button('30天').props.onClick();
    });
    const statsSignal = apiMock.getSiteSnapshot.mock.calls[1][2].signal;
    await act(async () => { root.update(<ToastProvider>{null}</ToastProvider>); });
    expect(fetch.mock.calls[0][1]?.signal?.aborted).toBe(true);
    expect(statsSignal.aborted).toBe(true);
    await act(async () => {
      finishProbe(new Response());
      finishStats({ sites: [], distribution: [], trend: [] });
    });
    expect(collectText(root.root)).not.toContain('全部测速完成');
  });

  it('updates site speed status without imperative document lookups', async () => {
    let root!: WebTestRenderer;

    try {
      await act(async () => {
        root = create(
          <ToastProvider>
            <Dashboard />
          </ToastProvider>,
        );
      });
      await flushMicrotasks();

      const speedButton = root!.root.find((node) => (
        node.type === 'button'
        && typeof node.props.onClick === 'function'
        && collectText(node).trim() === '测速'
      ));

      await act(async () => {
        await speedButton.props.onClick();
      });
      await flushMicrotasks();

      expect(globalThis.document.getElementById).not.toHaveBeenCalled();
    } finally {
      root?.unmount();
    }
  });

  it('updates bulk site speed status without imperative document lookups', async () => {
    let root!: WebTestRenderer;

    try {
      await act(async () => {
        root = create(
          <ToastProvider>
            <Dashboard />
          </ToastProvider>,
        );
      });
      await flushMicrotasks();

      const bulkSpeedButton = root!.root.find((node) => (
        node.type === 'button'
        && typeof node.props.onClick === 'function'
        && collectText(node).trim() === '一键测速'
      ));

      await act(async () => {
        await bulkSpeedButton.props.onClick();
      });
      await flushMicrotasks();

      expect(globalThis.document.getElementById).not.toHaveBeenCalled();
    } finally {
      root?.unmount();
    }
  });
});
