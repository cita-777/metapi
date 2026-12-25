import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, create } from 'react-test-renderer';
import { collectText, flushMicrotasks } from '../test-utils/renderer.js';
import { MemoryRouter, useLocation } from 'react-router-dom';
import SearchModal from './SearchModal.js';

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    search: vi.fn(),
  },
}));

vi.mock('../api.js', () => ({
  api: apiMock,
}));

vi.mock('../i18n.js', () => ({
  useI18n: () => ({
    t: (value: string) => value,
  }),
}));

function LocationProbe() {
  const location = useLocation();
  return <div id="location-probe">{`${location.pathname}${location.search}`}</div>;
}

describe('SearchModal results', () => {
  beforeEach(() => {
    apiMock.search.mockReset();
    vi.useFakeTimers();
    Object.defineProperty(globalThis, 'window', {
      value: globalThis,
      configurable: true,
      writable: true,
    });
    Object.defineProperty(globalThis, 'document', {
      value: {
        addEventListener: () => undefined,
        removeEventListener: () => undefined,
      },
      configurable: true,
      writable: true,
    });
  });

  afterEach(() => {
    vi.runOnlyPendingTimers();
    vi.useRealTimers();
    vi.clearAllMocks();
  });

  it('aborts stale searches immediately, ignores late results and cancels on close', async () => {
    let finishOld!: (value: unknown) => void;
    apiMock.search
      .mockImplementationOnce(() => new Promise(resolve => { finishOld = resolve; }))
      .mockResolvedValueOnce({ sites: [{ id: 1, name: '最新结果' }] })
      .mockImplementationOnce(() => new Promise(() => {}));
    const modal = (open: boolean) => <MemoryRouter><SearchModal open={open} onClose={() => {}} /></MemoryRouter>;
    let root!: WebTestRenderer;
    await act(async () => { root = create(modal(true)); });
    const input = (value: string) => act(async () => {
      root.root.findByType('input').props.onChange({ target: { value } });
    });
    const tick = () => act(async () => { vi.advanceTimersByTime(300); });
    try {
      await input('q1');
      await tick();
      await input('q2');
      expect(apiMock.search.mock.calls[0][1].signal.aborted).toBe(true);
      await tick();
      await act(async () => { finishOld({ sites: [{ id: 2, name: '过期结果' }] }); });
      expect(collectText(root.root)).toContain('最新结果');
      expect(collectText(root.root)).not.toContain('过期结果');
      await input('q3');
      await tick();
      await act(async () => { root.update(modal(false)); });
      expect(apiMock.search.mock.calls[2][1].signal.aborted).toBe(true);
    } finally {
      await act(async () => { root.unmount(); });
    }
  });

  it('distinguishes failed searches from empty results and clears pending work on unmount', async () => {
    apiMock.search.mockRejectedValueOnce(new Error('offline'));
    let root!: WebTestRenderer;
    await act(async () => {
      root = create(<MemoryRouter><SearchModal open onClose={() => {}} /></MemoryRouter>);
    });
    try {
      const input = root.root.findByType('input');
      await act(async () => { input.props.onChange({ target: { value: 'q1' } }); });
      await act(async () => { vi.advanceTimersByTime(300); });
      expect(collectText(root.root)).toContain('请求失败');
      expect(collectText(root.root)).not.toContain('没有找到匹配结果');
      await act(async () => { input.props.onChange({ target: { value: 'q2' } }); });
      expect(collectText(root.root)).not.toContain('请求失败');
    } finally {
      await act(async () => { root.unmount(); });
    }
    vi.advanceTimersByTime(300);
    expect(apiMock.search).toHaveBeenCalledTimes(1);
  });

  it('用自定义名称区分账号名相同的连接，没有时显示账号名', async () => {
    const account = { username: 'alice', balance: 0, segment: 'session', site: { name: '同一站点' } };
    apiMock.search.mockResolvedValue({
      accounts: [
        { ...account, id: 1, displayName: '主力' },
        { ...account, id: 2, displayName: '备用' },
        { ...account, id: 3, displayName: null },
      ],
    });
    let root!: WebTestRenderer;
    await act(async () => {
      root = create(<MemoryRouter><SearchModal open onClose={() => {}} /></MemoryRouter>);
    });
    try {
      await act(async () => { root.root.findByType('input').props.onChange({ target: { value: 'alice' } }); });
      await act(async () => { vi.advanceTimersByTime(300); });
      const rows = root.root.findAll((node) => node.type === 'button').map(collectText).filter((text) => text.includes('同一站点'));
      expect(rows).toHaveLength(3);
      expect(rows[0]).toContain('主力');
      expect(rows[1]).toContain('备用');
      expect(rows[2]).toContain('alice');
    } finally {
      await act(async () => { root.unmount(); });
    }
  });

  it('renders account token results and navigates API key accounts to the apikey segment', async () => {
    apiMock.search.mockResolvedValue({
      models: [],
      sites: [],
      checkinLogs: [],
      proxyLogs: [],
      accounts: [
        { id: 7, username: 'oauth-user', isOauth: true, status: 'expired' },
        {
          id: 8,
          username: '',
          balance: 0,
          segment: 'apikey',
          site: { name: 'Key Search Site' },
        },
      ],
      accountTokens: [
        {
          id: 15,
          name: 'search-token',
          tokenGroup: 'default',
          accountId: 8,
          account: { username: '' },
          site: { name: 'Key Search Site' },
        },
      ],
    });

    const onClose = vi.fn();
    let root!: WebTestRenderer;
    try {
      await act(async () => {
        root = create(
          <MemoryRouter initialEntries={['/']}>
            <LocationProbe />
            <SearchModal open onClose={onClose} />
          </MemoryRouter>,
        );
      });

      const input = root.root.findByType('input');
      await act(async () => {
        input.props.onChange({ target: { value: 'search' } });
      });
      await act(async () => {
        vi.advanceTimersByTime(300);
        await Promise.resolve();
      });
      await flushMicrotasks();

      const rendered = JSON.stringify(root.toJSON());
      expect(rendered).toContain('账号令牌');
      expect(rendered).toContain('search-token');
      expect(rendered).toContain('API Key 连接');

      const buttons = root.root.findAll((node) => node.type === 'button');
      const oauthButton = buttons.find((node) => collectText(node).includes('oauth-user'));
      await act(async () => { oauthButton!.props.onClick(); });
      expect(collectText(root.root.findByProps({ id: 'location-probe' }))).toBe('/oauth?focusAccountId=7');
      const accountButton = buttons.find((node) => collectText(node).includes('API Key 连接'));
      expect(accountButton).toBeTruthy();

      await act(async () => {
        accountButton!.props.onClick();
      });
      const locationAfterAccountClick = root.root.find((node) => node.props?.id === 'location-probe');
      expect(collectText(locationAfterAccountClick)).toBe('/accounts?segment=apikey&focusAccountId=8');
    } finally {
      root?.unmount();
    }
  });
});
