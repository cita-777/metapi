import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, create, type ReactTestInstance } from 'react-test-renderer';
import { collectText, flushMicrotasks } from '../test-utils/renderer.js';
import { MemoryRouter } from 'react-router-dom';
import { ToastProvider } from '../components/Toast.js';
import TokenRoutes from './TokenRoutes.js';

const { apiMock, getBrandMock } = vi.hoisted(() => ({
  apiMock: {
    getRoutesSummary: vi.fn(),
    getRouteChannels: vi.fn(),
    getModelTokenCandidates: vi.fn(),
    getRouteDecisionsBatch: vi.fn(),
    getRouteWideDecisionsBatch: vi.fn(),
    updateRoute: vi.fn(),
    batchUpdateRoutes: vi.fn(),
  },
  getBrandMock: vi.fn(),
}));

vi.mock('../api.js', () => ({
  api: apiMock,
}));

vi.mock('react-dom', async () => {
  const actual = await vi.importActual<typeof import('react-dom')>('react-dom');
  return {
    ...actual,
    createPortal: (node: unknown) => node,
  };
});

vi.mock('../components/useIsMobile.js', () => ({
  useIsMobile: () => true,
}));

vi.mock('../components/BrandIcon.js', () => ({
  BrandGlyph: ({ brand, icon, model }: { brand?: { name?: string } | null; icon?: string | null; model?: string | null }) => (
    <span>{brand?.name || icon || model || ''}</span>
  ),
  InlineBrandIcon: ({ model }: { model: string }) => model ? <span>{model}</span> : null,
  getBrand: (...args: unknown[]) => getBrandMock(...args),
  hashColor: () => 'linear-gradient(135deg,#4f46e5,#818cf8)',
  normalizeBrandIconKey: (icon: string) => icon,
}));

function findButton(root: ReactTestInstance, label: string) {
  return root.find((node) => node.type === 'button' && collectText(node) === label);
}

describe('TokenRoutes mobile layout', () => {
  let renderer: WebTestRenderer | undefined;
  const route = {
    id: 1,
    modelPattern: 'gpt-4o-mini',
    displayName: 'gpt-4o-mini',
    displayIcon: null,
    modelMapping: null,
    routingStrategy: 'weighted',
    enabled: true,
    channelCount: 1,
    enabledChannelCount: 1,
    siteNames: ['site-a'],
    decisionSnapshot: null,
    decisionRefreshedAt: null,
  };

  async function renderRoutes() {
    await act(async () => {
      renderer = create(
        <MemoryRouter initialEntries={['/routes']}>
          <ToastProvider><TokenRoutes /></ToastProvider>
        </MemoryRouter>,
      );
    });
    await flushMicrotasks();
    return renderer!.root;
  }

  beforeEach(() => {
    vi.clearAllMocks();
    vi.stubGlobal('IntersectionObserver', class {
      observe() {}
      disconnect() {}
      unobserve() {}
    });
    getBrandMock.mockReturnValue(null);
    apiMock.getRoutesSummary.mockResolvedValue([{ ...route, routeMode: 'pattern' }]);
    apiMock.getRouteChannels.mockResolvedValue([
      {
        id: 11,
        accountId: 101,
        tokenId: 1001,
        sourceModel: 'gpt-4o-mini',
        priority: 0,
        weight: 1,
        enabled: true,
        manualOverride: false,
        successCount: 0,
        failCount: 0,
        account: { username: 'user_a' },
        site: { name: 'site-a' },
        token: { id: 1001, name: 'token-a', accountId: 101, enabled: true, isDefault: true },
      },
    ]);
    apiMock.getModelTokenCandidates.mockResolvedValue({ models: {} });
    apiMock.getRouteDecisionsBatch.mockResolvedValue({ decisions: {} });
    apiMock.getRouteWideDecisionsBatch.mockResolvedValue({ decisions: {} });
    apiMock.updateRoute.mockResolvedValue({});
    apiMock.batchUpdateRoutes.mockResolvedValue({ success: true, updatedCount: 1 });
  });

  afterEach(() => {
    act(() => renderer?.unmount());
    renderer = undefined;
    vi.unstubAllGlobals();
  });

  it('reveals route strategy and channel details for a route without an explicit mode', async () => {
    apiMock.getRoutesSummary.mockResolvedValue([route]);
    apiMock.getModelTokenCandidates.mockResolvedValue({
      models: {
        'gpt-4o-mini': [
          {
            accountId: 101,
            tokenId: 1001,
            tokenName: 'token-a',
            isDefault: true,
            username: 'user_a',
            siteId: 1,
            siteName: 'site-a',
          },
        ],
      },
    });
    const root = await renderRoutes();
    const card = root.findByProps({ className: 'mobile-card' });
    const summary = collectText(card);
    expect(summary).toContain('详情');
    expect(summary).toContain('禁用');
    expect(summary).toContain('添加通道');
    await act(async () => { findButton(card, '详情').props.onClick(); });
    await flushMicrotasks();

    const details = collectText(root.findByProps({ className: 'mobile-card-list' }));
    expect(details).toContain('路由策略');
    expect(details).toContain('权重随机');
    expect(details).toContain('P0 · 1 通道');
    expect(details).toContain('user_a');
    expect(details).toContain('token-a');
  });

  it('disables a route from its card and keeps its details accessible', async () => {
    const root = await renderRoutes();
    expect(collectText(root)).toContain('筛选');
    const card = root.findByProps({ className: 'mobile-card' });
    const actions = card.findAllByType('button').map(collectText);
    expect(actions).toEqual(expect.arrayContaining(['详情', '编辑', '禁用', '添加通道']));

    await act(async () => { findButton(card, '禁用').props.onClick(); });
    expect(apiMock.updateRoute).toHaveBeenCalledWith(1, { enabled: false });
    expect(card.findAllByType('button').map(collectText)).toContain('启用');

    await act(async () => { findButton(card, '详情').props.onClick(); });
    await flushMicrotasks();
    const details = collectText(root.findByProps({ className: 'mobile-card-list' }));
    expect(details).toContain('user_a');
    expect(details).toContain('token-a');
    expect(details).toContain('site-a');
  });

  it('lets mobile users select a route and batch disable it', async () => {
    const confirm = vi.fn(() => true);
    vi.stubGlobal('window', { confirm });
    const root = await renderRoutes();
    await act(async () => { findButton(root, '批量操作').props.onClick(); });
    await act(async () => {
      root.findByProps({ 'data-testid': 'route-select-1' }).props.onChange({ target: { checked: true } });
    });
    await act(async () => { await findButton(root, '批量禁用').props.onClick(); });
    await flushMicrotasks();

    expect(confirm).toHaveBeenCalledWith('确认批量禁用 1 条路由？');
    expect(apiMock.batchUpdateRoutes).toHaveBeenCalledWith({ ids: [1], action: 'disable' });
    expect(root.findAllByType('button').map(collectText)).toContain('批量操作');
  });
});
