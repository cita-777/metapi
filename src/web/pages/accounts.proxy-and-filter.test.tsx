import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, create, type ReactTestRenderer } from 'react-test-renderer';
import { collectText } from '../test-utils/renderer.js';
import { MemoryRouter } from 'react-router-dom';
import Accounts from './Accounts.js';
import ModernSelect from '../components/ModernSelect.js';
import EnabledOnlyToggle from '../components/EnabledOnlyToggle.js';
import AccountProxyField from './accounts/AccountProxyField.js';

const { apiMock, toastMock } = vi.hoisted(() => ({
  apiMock: {
    getAccountsSnapshot: vi.fn(),
    getOAuthConnections: vi.fn(),
    verifyToken: vi.fn(),
    addAccount: vi.fn(),
    loginAccount: vi.fn(),
  },
  toastMock: { success: vi.fn(), error: vi.fn(), info: vi.fn() },
}));
vi.mock('../api.js', () => ({ api: apiMock }));
vi.mock('../components/Toast.js', () => ({ useToast: () => toastMock }));

function button(root: ReactTestRenderer, label: string) {
  return root.root.find((node) => node.type === 'button' && collectText(node).trim() === label);
}

async function renderPage(entry = '/accounts?create=1&siteId=10') {
  let root!: ReactTestRenderer;
  await act(async () => { root = create(<MemoryRouter initialEntries={[entry]}><Accounts /></MemoryRouter>); });
  return root;
}

describe('Accounts connection proxy and enabled filter', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    const storage = new Map<string, string>();
    vi.stubGlobal('localStorage', {
      getItem: (key: string) => storage.get(key) ?? null,
      setItem: (key: string, value: string) => storage.set(key, value),
      removeItem: (key: string) => storage.delete(key),
    });
    apiMock.getAccountsSnapshot.mockResolvedValue({
      sites: [{ id: 10, name: 'Demo', platform: 'new-api', status: 'active' }],
      accounts: [],
    });
    apiMock.addAccount.mockResolvedValue({ id: 50, tokenType: 'session' });
    apiMock.loginAccount.mockResolvedValue({ success: true, apiTokenFound: true });
  });
  afterEach(() => { vi.unstubAllGlobals(); });

  it.each(['session', 'apikey'])('sends the same proxy when verifying and saving a %s connection', async (mode) => {
    apiMock.verifyToken.mockResolvedValue({ success: true, tokenType: mode, modelCount: 1 });
    const root = await renderPage(`/accounts?create=1&siteId=10&segment=${mode}`);
    try {
      await act(async () => {
        root.root.findByType('textarea').props.onChange({ target: { value: 'fixture-token' } });
        root.root.findByType(AccountProxyField).props.onChange('  http://localhost:7890  ');
      });
      const verifyButton = root.root.find((node) => node.type === 'button' && collectText(node).includes('验证') && !collectText(node).includes('添加'));
      await act(async () => { await verifyButton.props.onClick(); });
      await act(async () => { await button(root, '添加连接').props.onClick(); });
      expect(apiMock.getAccountsSnapshot).toHaveBeenNthCalledWith(1, expect.objectContaining({ includeOauth: false }), { signal: expect.any(AbortSignal) });
      expect(apiMock.getAccountsSnapshot).toHaveBeenLastCalledWith({ refresh: true, includeOauth: false }, { signal: expect.any(AbortSignal) });
      expect(collectText(root.root)).toContain('OAuth 管理');
      expect(apiMock.verifyToken).toHaveBeenCalledWith(expect.objectContaining({ siteId: 10, proxyUrl: 'http://localhost:7890', credentialMode: mode }));
      expect(apiMock.addAccount).toHaveBeenCalledWith(expect.objectContaining({ siteId: 10, proxyUrl: 'http://localhost:7890', credentialMode: mode }));
    } finally { act(() => root.unmount()); }
  });

  it('sends the proxy in the password login flow', async () => {
    const root = await renderPage();
    try {
      act(() => button(root, '账号密码登录').props.onClick());
      act(() => {
        root.root.findAllByType(ModernSelect).find((node) => node.props.placeholder === '选择站点')!.props.onChange('10');
        root.root.findByProps({ placeholder: '用户名' }).props.onChange({ target: { value: 'fixture-user' } });
        root.root.findByProps({ placeholder: '密码' }).props.onChange({ target: { value: 'fixture-password' } });
        root.root.findByType(AccountProxyField).props.onChange('socks5://localhost:1080');
      });
      const loginButton = root.root.find((node) => node.type === 'button' && node.props.className === 'btn btn-success');
      await act(async () => { await loginButton.props.onClick(); });
      expect(apiMock.loginAccount).toHaveBeenCalledWith(expect.objectContaining({ proxyUrl: 'socks5://localhost:1080' }));
    } finally { act(() => root.unmount()); }
  });

  it('ignores verification success for an old proxy after the proxy changes', async () => {
    let resolveVerification!: (value: unknown) => void;
    apiMock.verifyToken.mockReturnValue(new Promise((resolve) => { resolveVerification = resolve; }));
    const root = await renderPage();
    try {
      act(() => {
        root.root.findByType('textarea').props.onChange({ target: { value: 'fixture-token' } });
        root.root.findByType(AccountProxyField).props.onChange('http://localhost:7890');
      });
      const verifyButton = root.root.find((node) => node.type === 'button' && collectText(node).includes('验证 Token'));
      act(() => { void verifyButton.props.onClick(); });
      act(() => root.root.findByType(AccountProxyField).props.onChange('http://localhost:7891'));
      await act(async () => { resolveVerification({ success: true, tokenType: 'session' }); });
      expect(button(root, '添加连接').props.disabled).toBe(true);
      expect(toastMock.success).not.toHaveBeenCalled();
    } finally { act(() => root.unmount()); }
  });

  it('persists disabled filtering while keeping expired connections visible and clearing hidden selections', async () => {
    const site = { id: 10, name: 'Demo', platform: 'new-api', status: 'active' };
    apiMock.getAccountsSnapshot.mockResolvedValue({ sites: [site], accounts: [
      { id: 1, username: 'active-user', accessToken: 'fixture', status: 'active', site },
      { id: 2, username: 'disabled-user', accessToken: 'fixture', status: 'disabled', site },
      { id: 3, username: 'expired-user', accessToken: 'fixture', status: 'expired', site },
      { id: 4, username: 'disabled-site-user', accessToken: 'fixture', status: 'active', site: { ...site, status: 'disabled' } },
    ] });
    let root = await renderPage('/accounts');
    try {
      act(() => root.root.findByProps({ 'data-testid': 'account-select-2' }).props.onChange({ target: { checked: true } }));
      act(() => root.root.findByType(EnabledOnlyToggle).props.onChange(true));
      expect(collectText(root.root)).toContain('active-user');
      expect(collectText(root.root)).toContain('expired-user');
      expect(collectText(root.root)).not.toContain('disabled-user');
      expect(collectText(root.root)).not.toContain('disabled-site-user');
      expect(root.root.findAllByProps({ 'data-testid': 'accounts-batch-refresh-balance' })).toHaveLength(0);
      act(() => root.unmount());
      root = await renderPage('/accounts');
      expect(root.root.findByType(EnabledOnlyToggle).props.checked).toBe(true);
      expect(collectText(root.root)).not.toContain('disabled-user');
    } finally { act(() => root.unmount()); }
  });

  it('redirects focusAccountId to /oauth when account is an OAuth connection', async () => {
    apiMock.getAccountsSnapshot.mockResolvedValue({
      accounts: [{ id: 1, username: 'normal-user', accessToken: 'fixture', status: 'active', site: { id: 1, name: 'Site', url: 'https://example.com', status: 'active' } }],
      sites: [{ id: 1, name: 'Site', url: 'https://example.com', status: 'active' }],
    });
    apiMock.getOAuthConnections.mockResolvedValue({
      items: [{ accountId: 42, provider: 'codex', status: 'active' }],
      total: 1,
      limit: 1,
      offset: 0,
    });
    let root = await renderPage('/accounts?focusAccountId=42&openRebind=1');
    try {
      await vi.waitFor(() => {
        expect(apiMock.getOAuthConnections).toHaveBeenCalledWith({ accountId: 42, limit: 1 });
      });
    } finally { act(() => root.unmount()); }
  });
});
