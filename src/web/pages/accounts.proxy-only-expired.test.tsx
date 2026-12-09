import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, create } from 'react-test-renderer';
import { collectText, flushMicrotasks } from '../test-utils/renderer.js';
import { MemoryRouter } from 'react-router-dom';
import { ToastProvider } from '../components/Toast.js';
import Accounts from './Accounts.js';
import { installAccountsSnapshotCompat } from '../test-utils/testApiCompat.js';

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    getAccounts: vi.fn(),
    getAccountsSnapshot: vi.fn(),
    getSites: vi.fn(),
  },
}));

vi.mock('../api.js', () => ({
  api: apiMock,
}));

describe('Accounts proxy-only expired state', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    installAccountsSnapshotCompat(apiMock);
  });

  afterEach(() => {
    vi.clearAllMocks();
  });

  it('does not show session-expired health copy or rebind action for proxy-only accounts', async () => {
    apiMock.getAccounts.mockResolvedValue([
      {
        id: 1,
        username: '',
        balance: 0,
        balanceUsed: 0,
        todayReward: 0,
        todaySpend: 0,
        accessToken: 'api-key-only-token',
        status: 'expired',
        checkinEnabled: false,
        runtimeHealth: {
          state: 'unhealthy',
          reason: '连接已过期，请更新 API Key',
        },
        capabilities: {
          canCheckin: false,
          canRefreshBalance: false,
          proxyOnly: true,
        },
        siteId: 10,
        site: { id: 10, name: '小呆api', status: 'active', url: 'https://example.com' },
      },
    ]);
    apiMock.getSites.mockResolvedValue([{ id: 10, name: '小呆api', platform: 'new-api', status: 'active' }]);

    let root!: WebTestRenderer;
    try {
      await act(async () => {
        root = create(
          <MemoryRouter initialEntries={['/accounts?segment=apikey']}>
            <ToastProvider>
              <Accounts />
            </ToastProvider>
          </MemoryRouter>,
        );
      });
      await flushMicrotasks();

      const rendered = JSON.stringify(root.toJSON());
      expect(rendered).not.toContain('仅代理');
      expect(rendered).toContain('已过期');
      expect(rendered).toContain('连接已过期，请更新 API Key');
      expect(rendered).not.toContain('访问令牌已过期');

      const badgeTexts = root.root.findAll((node) => (
        node.type === 'span'
        && typeof node.props.className === 'string'
        && node.props.className.includes('badge')
      )).map((node) => collectText(node).trim());
      expect(badgeTexts).toContain('已过期');
      expect(badgeTexts).not.toContain('健康');

      const actionTexts = root.root.findAll((node) => node.type === 'button').map((node) => collectText(node));
      expect(actionTexts).not.toContain('重新绑定');
    } finally {
      root?.unmount();
    }
  });
});
