import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, create, type ReactTestInstance } from 'react-test-renderer';
import { MemoryRouter } from 'react-router-dom';
import { ToastProvider } from '../components/Toast.js';
import Accounts from './Accounts.js';
import CenteredModal from '../components/CenteredModal.js';
import { installAccountsSnapshotCompat } from './testApiCompat.js';

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    getAccounts: vi.fn(),
    getAccountsSnapshot: vi.fn(),
    getSites: vi.fn(),
    loginAccount: vi.fn(),
  },
}));

vi.mock('../api.js', () => ({
  api: apiMock,
}));

function collectText(node: ReactTestInstance): string {
  const children = node.children || [];
  return children.map((child) => {
    if (typeof child === 'string') return child;
    return collectText(child);
  }).join('');
}

async function flushMicrotasks() {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
  });
}

describe('Accounts rebind modal', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    installAccountsSnapshotCompat(apiMock);
  });

  afterEach(() => {
    vi.clearAllMocks();
  });

  it('opens centered rebind modal when clicking rebind action', async () => {
    apiMock.getAccounts.mockResolvedValue([
      {
        id: 1,
        username: 'tester',
        balance: 100,
        balanceUsed: 0,
        todayReward: 0,
        todaySpend: 0,
        accessToken: 'session-token',
        status: 'expired',
        checkinEnabled: true,
        siteId: 10,
        site: { id: 10, name: 'Demo Site', status: 'active', url: 'https://example.com' },
        runtimeHealth: { state: 'unhealthy', reason: '访问令牌失效' },
      },
    ]);
    apiMock.getSites.mockResolvedValue([{ id: 10, name: 'Demo Site', platform: 'new-api', status: 'active' }]);

    let root!: WebTestRenderer;
    try {
      await act(async () => {
        root = create(
          <MemoryRouter initialEntries={['/accounts']}>
            <ToastProvider>
              <Accounts />
            </ToastProvider>
          </MemoryRouter>,
        );
      });
      await flushMicrotasks();

      const rebindButton = root.root.find((node) => (
        node.type === 'button'
        && typeof node.props.onClick === 'function'
        && collectText(node).trim() === '重新绑定'
      ));

      await act(async () => {
        rebindButton.props.onClick();
      });
      await flushMicrotasks();

      const modal = root.root.find((node) => (
        node.type === 'div'
        && typeof node.props.className === 'string'
        && node.props.className.includes('modal-content')
      ));
      expect(String(modal.props.className)).toContain('modal-content');
      expect(JSON.stringify(root.toJSON())).toContain('重新绑定 Session Token');
      expect(JSON.stringify(root.toJSON())).toContain('粘贴新的 Session Token');
    } finally {
      root?.unmount();
    }
  });
  it('masks rebind passwords and ignores completion from a closed account panel', async () => {
    const site = { id: 10, name: 'Local fixture', platform: 'sub2api', status: 'active', url: 'https://example.test' };
    apiMock.getAccounts.mockResolvedValue([1, 2].map((id) => ({ id, siteId: 10, username: `user${id}@example.test`, site, accessToken: 'local-fixture', status: 'expired', balance: 0, runtimeHealth: { state: 'unhealthy' } })));
    apiMock.getSites.mockResolvedValue([site]);
    let finish!: (value: unknown) => void;
    apiMock.loginAccount.mockImplementation(() => new Promise((resolve) => { finish = resolve; }));
    let root!: WebTestRenderer;
    try {
      await act(async () => { root = create(<MemoryRouter><ToastProvider><Accounts /></ToastProvider></MemoryRouter>); });
      const rebindButtons = () => root.root.findAll((node) => node.type === 'button' && collectText(node).trim() === '重新绑定');
      await act(async () => { rebindButtons()[0].props.onClick(); });
      const password = root.root.findByProps({ placeholder: '登录密码' });
      expect(password.props.type).toBe('password');
      await act(async () => { password.props.onChange({ target: { value: 'local-test-password' } }); });
      const submit = root.root.findAllByType('button').find((node) => collectText(node).includes('登录并重新绑定'));
      expect(submit).toBeDefined();
      await act(async () => { submit!.props.onClick(); });
      expect(apiMock.loginAccount).toHaveBeenCalledWith(expect.objectContaining({ accountId: 1 }));
      expect(root.root.findAllByType('button').filter((node) => ['邮箱密码', 'Session Token'].includes(collectText(node).trim())).every((node) => node.props.disabled)).toBe(true);
      await act(async () => { root.root.findAllByType(CenteredModal).find((node) => node.props.open && node.props.onClose)!.props.onClose(); });
      await act(async () => { rebindButtons()[1].props.onClick(); });
      await act(async () => { finish({ success: true, account: { id: 1 } }); });
      expect(root.root.findByProps({ placeholder: '站点登录邮箱' }).props.value).toBe('user2@example.test');
      expect(root.root.findAllByType('button').filter((node) => ['邮箱密码', 'Session Token'].includes(collectText(node).trim())).every((node) => !node.props.disabled)).toBe(true);
    } finally { root?.unmount(); }
  });

});
