import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, create, type ReactTestInstance, type ReactTestRenderer } from 'react-test-renderer';
import { MemoryRouter } from 'react-router-dom';
import Sites from './Sites.js';
import EnabledOnlyToggle from '../components/EnabledOnlyToggle.js';

const { apiMock, toastMock } = vi.hoisted(() => ({
  apiMock: { getSites: vi.fn(), getSiteCheckinPresets: vi.fn(), addSite: vi.fn(), detectSite: vi.fn() },
  toastMock: { success: vi.fn(), error: vi.fn(), info: vi.fn() },
}));
vi.mock('../api.js', () => ({ api: apiMock }));
vi.mock('../components/Toast.js', () => ({ useToast: () => toastMock }));

function text(node: ReactTestInstance): string {
  return node.children.map((child) => typeof child === 'string' ? child : text(child)).join('');
}

function button(root: ReactTestRenderer, label: string) {
  return root.root.find((node) => node.type === 'button' && text(node).trim() === label);
}

async function renderPage() {
  let root!: ReactTestRenderer;
  await act(async () => { root = create(<MemoryRouter><Sites /></MemoryRouter>); });
  return root;
}

describe('Sites failures and enabled filter', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    const storage = new Map<string, string>();
    vi.stubGlobal('localStorage', {
      getItem: (key: string) => storage.get(key) ?? null,
      setItem: (key: string, value: string) => storage.set(key, value),
      removeItem: (key: string) => storage.delete(key),
    });
    apiMock.getSites.mockResolvedValue([]);
    apiMock.getSiteCheckinPresets.mockResolvedValue([]);
  });
  afterEach(() => { vi.unstubAllGlobals(); });

  it.each(['http-error', 'legacy-error-body', 'missing-id'])('keeps the form open and reports %s creation failures', async (kind) => {
    const error = 'Could not detect platform. Please specify manually.';
    if (kind === 'http-error') apiMock.addSite.mockRejectedValue(new Error(error));
    else apiMock.addSite.mockResolvedValue(kind === 'legacy-error-body' ? { error } : {});
    const root = await renderPage();
    try {
      act(() => button(root, '+ 添加站点').props.onClick());
      act(() => {
        root.root.findByProps({ placeholder: '站点名称' }).props.onChange({ target: { value: 'Unknown' } });
        root.root.findByProps({ 'data-testid': 'site-primary-url-input' }).props.onChange({ target: { value: 'https://unknown.example.test' } });
      });
      await act(async () => { await button(root, '保存站点').props.onClick(); });
      expect(toastMock.error).toHaveBeenCalled();
      expect(toastMock.success).not.toHaveBeenCalled();
      expect(root.root.findByProps({ placeholder: '站点名称' }).props.value).toBe('Unknown');
      expect(text(root.root)).not.toContain('添加账号（用户名密码登录）');
    } finally { act(() => root.unmount()); }
  });

  it('reports detection HTTP errors without a success toast', async () => {
    apiMock.detectSite.mockRejectedValue(new Error('Could not detect platform'));
    const root = await renderPage();
    try {
      act(() => button(root, '+ 添加站点').props.onClick());
      act(() => root.root.findByProps({ 'data-testid': 'site-primary-url-input' }).props.onChange({ target: { value: 'https://unknown.example.test' } }));
      await act(async () => { await button(root, '自动检测').props.onClick(); });
      expect(toastMock.error).toHaveBeenCalledWith('Could not detect platform');
      expect(toastMock.success).not.toHaveBeenCalled();
    } finally { act(() => root.unmount()); }
  });

  it('hides disabled sites, clears hidden selections, and restores the saved filter', async () => {
    apiMock.getSites.mockResolvedValue([
      { id: 1, name: 'active-site', url: 'https://active.test', platform: 'openai', status: 'active' },
      { id: 2, name: 'disabled-site', url: 'https://disabled.test', platform: 'openai', status: 'disabled' },
    ]);
    let root = await renderPage();
    try {
      act(() => root.root.findByProps({ 'data-testid': 'site-select-2' }).props.onChange({ target: { checked: true } }));
      act(() => root.root.findByType(EnabledOnlyToggle).props.onChange(true));
      expect(text(root.root)).toContain('active-site');
      expect(text(root.root)).not.toContain('disabled-site');
      expect(root.root.findAllByProps({ 'data-testid': 'sites-batch-enable-system-proxy' })).toHaveLength(0);
      act(() => root.unmount());
      root = await renderPage();
      expect(root.root.findByType(EnabledOnlyToggle).props.checked).toBe(true);
      expect(text(root.root)).not.toContain('disabled-site');
    } finally { act(() => root.unmount()); }
  });
});
