import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, create } from 'react-test-renderer';
import { collectText, flushMicrotasks } from '../test-utils/renderer.js';
import { MemoryRouter } from 'react-router-dom';
import { ToastProvider } from '../components/Toast.js';
import Models from './Models.js';

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    getModelsMarketplace: vi.fn(),
  },
}));

vi.mock('../api.js', () => ({
  api: apiMock,
}));

describe('Models marketplace', () => {
  const originalDocument = globalThis.document;
  const originalMutationObserver = globalThis.MutationObserver;
  const originalWindow = globalThis.window;

  beforeEach(() => {
    vi.clearAllMocks();
    globalThis.document = {
      documentElement: {
        getAttribute: () => 'light',
      },
    } as unknown as Document;
    globalThis.MutationObserver = class {
      observe() {}
      disconnect() {}
    } as unknown as typeof MutationObserver;
    apiMock.getModelsMarketplace.mockResolvedValue({
      models: [
        {
          name: 'gpt-4o',
          accountCount: 1,
          tokenCount: 1,
          avgLatency: 320,
          successRate: 98,
          description: null,
          tags: [],
          supportedEndpointTypes: [],
          pricingSources: [],
          accounts: [
            {
              id: 1,
              site: 'Demo Site',
              username: 'tester',
              latency: 320,
              balance: 12.5,
              tokens: [{ id: 1, name: 'default', isDefault: true }],
            },
          ],
        },
      ],
    });
  });

  afterEach(() => {
    vi.clearAllMocks();
    globalThis.document = originalDocument;
    globalThis.MutationObserver = originalMutationObserver;
    globalThis.window = originalWindow;
  });

  describe('timers', () => {
    let root: WebTestRenderer;
    const refresh = () => root.root.findByProps({ 'aria-label': '刷新' }).props.onClick();
    const copyButton = () => root.root.findByProps({ 'aria-label': '复制模型名' });
    const copyIcon = () => copyButton().findByType('svg').props.stroke;

    beforeEach(async () => {
      vi.useFakeTimers();
      vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
      vi.stubGlobal('navigator', { clipboard: { writeText: vi.fn().mockResolvedValue(undefined) } });
      await act(async () => {
        root = create(<MemoryRouter><ToastProvider><Models /></ToastProvider></MemoryRouter>);
      });
    });

    afterEach(() => {
      act(() => root.unmount());
      vi.restoreAllMocks();
      vi.unstubAllGlobals();
      vi.useRealTimers();
    });

    it('waits 1200ms before fetching metadata on initial load', async () => {
      await act(async () => { await vi.advanceTimersByTimeAsync(1199); });
      expect(apiMock.getModelsMarketplace).toHaveBeenCalledOnce();
      await act(async () => { await vi.advanceTimersByTimeAsync(1); });
      expect(apiMock.getModelsMarketplace).toHaveBeenLastCalledWith({ includePricing: true });
    });

    it('replaces the initial metadata delay on refresh and restarts copy feedback', async () => {
      await act(async () => { refresh(); });
      expect(apiMock.getModelsMarketplace).toHaveBeenLastCalledWith({ refresh: true, includePricing: false });
      act(() => { copyButton().props.onClick(); });
      await act(async () => { await vi.advanceTimersByTimeAsync(599); });
      expect(apiMock.getModelsMarketplace).toHaveBeenCalledTimes(2);
      await act(async () => { await vi.advanceTimersByTimeAsync(1); });
      expect(apiMock.getModelsMarketplace).toHaveBeenLastCalledWith({ includePricing: true });
      act(() => { copyButton().props.onClick(); });
      await act(async () => { await vi.advanceTimersByTimeAsync(1499); });
      expect(copyIcon()).toBe('var(--color-success)');
      await act(async () => { await vi.advanceTimersByTimeAsync(1); });
      expect(copyIcon()).toBe('currentColor');
      expect(apiMock.getModelsMarketplace).toHaveBeenCalledTimes(3);
    });

    it('cancels refresh and copy callbacks on unmount', async () => {
      await act(async () => { refresh(); });
      act(() => { copyButton().props.onClick(); });
      expect(vi.getTimerCount()).toBe(2);
      const error = vi.spyOn(console, 'error');
      const warn = vi.spyOn(console, 'warn');
      act(() => root.unmount());
      expect(vi.getTimerCount()).toBe(0);
      await vi.advanceTimersByTimeAsync(2000);
      expect(apiMock.getModelsMarketplace).toHaveBeenCalledTimes(2);
      expect(error).not.toHaveBeenCalled();
      expect(warn).not.toHaveBeenCalled();
    });

    it('does not schedule metadata when a refresh resolves after unmount', async () => {
      act(() => {
        refresh();
        root.unmount();
      });
      await Promise.resolve();
      expect(apiMock.getModelsMarketplace).toHaveBeenCalledTimes(2);
      expect(vi.getTimerCount()).toBe(0);
    });
  });

  it('renders readable Chinese labels and fallback descriptions for marketplace models', async () => {
    let root!: WebTestRenderer;

    try {
      await act(async () => {
        root = create(
          <MemoryRouter initialEntries={['/models']}>
            <ToastProvider>
              <Models />
            </ToastProvider>
          </MemoryRouter>,
        );
      });
      await flushMicrotasks();

      const initialText = collectText(root!.root);
      expect(initialText).toContain('品牌');
      expect(initialText).toContain('排序方式');
      expect(initialText).toContain('模型广场');

      const cards = root!.root.findAll((node) => (
        node.type === 'div'
        && typeof node.props.className === 'string'
        && node.props.className.includes('model-card')
        && typeof node.props.onClick === 'function'
      ));
      expect(cards.length).toBeGreaterThan(0);

      await act(async () => {
        cards[0]!.props.onClick();
      });
      await flushMicrotasks();

      const expandedText = collectText(root!.root);
      expect(expandedText).toContain('当前上游仅返回模型 ID，未返回描述字段。');
      expect(expandedText).toContain('基础信息');
      expect(expandedText).toContain('站点');
      expect(expandedText).toContain('余额');
    } finally {
      await act(async () => { root?.unmount(); });
    }
  });

  it('shows newly recognized brands in the marketplace filter panel', async () => {
    apiMock.getModelsMarketplace.mockResolvedValue({
      models: [
        {
          name: 'nvidia/vila',
          accountCount: 1,
          tokenCount: 1,
          avgLatency: 210,
          successRate: 97,
          description: null,
          tags: [],
          supportedEndpointTypes: [],
          pricingSources: [],
          accounts: [
            {
              id: 1,
              site: '公益站 A',
              username: 'tester',
              latency: 210,
              balance: 6.5,
              tokens: [{ id: 1, name: 'default', isDefault: true }],
            },
          ],
        },
        {
          name: 'deepl-zh-en',
          accountCount: 1,
          tokenCount: 1,
          avgLatency: 160,
          successRate: 99,
          description: null,
          tags: [],
          supportedEndpointTypes: [],
          pricingSources: [],
          accounts: [
            {
              id: 2,
              site: '公益站 B',
              username: 'tester',
              latency: 160,
              balance: 8.8,
              tokens: [{ id: 2, name: 'default', isDefault: true }],
            },
          ],
        },
      ],
    });

    let root!: WebTestRenderer;

    try {
      await act(async () => {
        root = create(
          <MemoryRouter initialEntries={['/models']}>
            <ToastProvider>
              <Models />
            </ToastProvider>
          </MemoryRouter>,
        );
      });
      await flushMicrotasks();

      const text = collectText(root!.root);
      expect(text).toContain('NVIDIA');
      expect(text).toContain('DeepL');
      expect(text).not.toContain('其他未归类的模型');
    } finally {
      await act(async () => { root?.unmount(); });
    }
  });

  it('shows newly added provider fallback brands without losing vendor brands in the filter panel', async () => {
    apiMock.getModelsMarketplace.mockResolvedValue({
      models: [
        {
          name: 'openrouter/openrouter-auto',
          accountCount: 1,
          tokenCount: 1,
          avgLatency: 180,
          successRate: 99,
          description: null,
          tags: [],
          supportedEndpointTypes: [],
          pricingSources: [],
          accounts: [
            {
              id: 1,
              site: '平台站 A',
              username: 'tester',
              latency: 180,
              balance: 9.9,
              tokens: [{ id: 1, name: 'default', isDefault: true }],
            },
          ],
        },
        {
          name: 'deepinfra/meta-llama/llama-3.3-70b-instruct',
          accountCount: 1,
          tokenCount: 1,
          avgLatency: 240,
          successRate: 98,
          description: null,
          tags: [],
          supportedEndpointTypes: [],
          pricingSources: [],
          accounts: [
            {
              id: 2,
              site: '平台站 B',
              username: 'tester',
              latency: 240,
              balance: 7.2,
              tokens: [{ id: 2, name: 'default', isDefault: true }],
            },
          ],
        },
        {
          name: 'groq/compound-beta',
          accountCount: 1,
          tokenCount: 1,
          avgLatency: 95,
          successRate: 99,
          description: null,
          tags: [],
          supportedEndpointTypes: [],
          pricingSources: [],
          accounts: [
            {
              id: 3,
              site: '平台站 C',
              username: 'tester',
              latency: 95,
              balance: 5.1,
              tokens: [{ id: 3, name: 'default', isDefault: true }],
            },
          ],
        },
      ],
    });

    let root!: WebTestRenderer;

    try {
      await act(async () => {
        root = create(
          <MemoryRouter initialEntries={['/models']}>
            <ToastProvider>
              <Models />
            </ToastProvider>
          </MemoryRouter>,
        );
      });
      await flushMicrotasks();

      const text = collectText(root!.root);
      expect(text).toContain('OpenRouter');
      expect(text).toContain('Meta');
      expect(text).toContain('Groq');
      expect(text).not.toContain('其他未归类的模型');
    } finally {
      await act(async () => { root?.unmount(); });
    }
  });

  it('shows user-reported recognizable brands in the marketplace filter panel', async () => {
    apiMock.getModelsMarketplace.mockResolvedValue({
      models: [
        {
          name: 'xiaomi/mimo-v2-pro',
          accountCount: 1,
          tokenCount: 1,
          avgLatency: 180,
          successRate: 99,
          description: null,
          tags: [],
          supportedEndpointTypes: [],
          pricingSources: [],
          accounts: [
            {
              id: 1,
              site: '平台站 A',
              username: 'tester',
              latency: 180,
              balance: 9.9,
              tokens: [{ id: 1, name: 'default', isDefault: true }],
            },
          ],
        },
        {
          name: 'arcee-ai/trinity-mini',
          accountCount: 1,
          tokenCount: 1,
          avgLatency: 240,
          successRate: 98,
          description: null,
          tags: [],
          supportedEndpointTypes: [],
          pricingSources: [],
          accounts: [
            {
              id: 2,
              site: '平台站 B',
              username: 'tester',
              latency: 240,
              balance: 7.2,
              tokens: [{ id: 2, name: 'default', isDefault: true }],
            },
          ],
        },
        {
          name: 'amazon/nova-premier-v1',
          accountCount: 1,
          tokenCount: 1,
          avgLatency: 95,
          successRate: 99,
          description: null,
          tags: [],
          supportedEndpointTypes: [],
          pricingSources: [],
          accounts: [
            {
              id: 3,
              site: '平台站 C',
              username: 'tester',
              latency: 95,
              balance: 5.1,
              tokens: [{ id: 3, name: 'default', isDefault: true }],
            },
          ],
        },
        {
          name: 'LongCat-Flash-Lite',
          accountCount: 1,
          tokenCount: 1,
          avgLatency: 95,
          successRate: 99,
          description: null,
          tags: [],
          supportedEndpointTypes: [],
          pricingSources: [],
          accounts: [
            {
              id: 4,
              site: '平台站 D',
              username: 'tester',
              latency: 95,
              balance: 5.1,
              tokens: [{ id: 4, name: 'default', isDefault: true }],
            },
          ],
        },
      ],
    });

    let root!: WebTestRenderer;

    try {
      await act(async () => {
        root = create(
          <MemoryRouter initialEntries={['/models']}>
            <ToastProvider>
              <Models />
            </ToastProvider>
          </MemoryRouter>,
        );
      });
      await flushMicrotasks();

      const text = collectText(root!.root);
      expect(text).toContain('Xiaomi MiMo');
      expect(text).toContain('Arcee');
      expect(text).toContain('Amazon Nova');
      expect(text).toContain('LongCat');
      expect(text).not.toContain('其他未归类的模型');
    } finally {
      await act(async () => { root?.unmount(); });
    }
  });

  it('keeps the mobile filter entry visible even while the first screen is still loading', async () => {
    globalThis.window = {
      innerWidth: 768,
      addEventListener: () => {},
      removeEventListener: () => {},
    } as unknown as Window & typeof globalThis;
    apiMock.getModelsMarketplace.mockImplementation(() => new Promise(() => {}));

    let root!: WebTestRenderer;

    try {
      await act(async () => {
        root = create(
          <MemoryRouter initialEntries={['/models']}>
            <ToastProvider>
              <Models />
            </ToastProvider>
          </MemoryRouter>,
        );
      });

      expect(collectText(root!.root)).toContain('筛选');
    } finally {
      await act(async () => { root?.unmount(); });
    }
  });

  it('limits expanded account and pricing detail to the selected site filter', async () => {
    apiMock.getModelsMarketplace.mockResolvedValue({
      models: [
        {
          name: 'gpt-4o',
          accountCount: 2,
          tokenCount: 3,
          avgLatency: 500,
          successRate: 96,
          description: 'demo model',
          tags: ['chat'],
          supportedEndpointTypes: ['openai'],
          pricingSources: [
            {
              siteId: 1,
              siteName: '站点 A',
              accountId: 1,
              username: 'user-a',
              ownerBy: null,
              enableGroups: [],
              groupPricing: {
                default: {
                  quotaType: 0,
                  inputPerMillion: 1,
                  outputPerMillion: 2,
                },
              },
            },
            {
              siteId: 2,
              siteName: '站点 B',
              accountId: 2,
              username: 'user-b',
              ownerBy: null,
              enableGroups: [],
              groupPricing: {
                default: {
                  quotaType: 0,
                  inputPerMillion: 3,
                  outputPerMillion: 4,
                },
              },
            },
          ],
          accounts: [
            {
              id: 1,
              site: '站点 A',
              username: 'user-a',
              latency: 320,
              balance: 12.5,
              tokens: [
                { id: 1, name: 'token-a-1', isDefault: true },
                { id: 2, name: 'token-a-2', isDefault: false },
              ],
            },
            {
              id: 2,
              site: '站点 B',
              username: 'user-b',
              latency: 680,
              balance: 8.4,
              tokens: [
                { id: 3, name: 'token-b-1', isDefault: true },
              ],
            },
          ],
        },
      ],
    });

    let root!: WebTestRenderer;

    try {
      await act(async () => {
        root = create(
          <MemoryRouter initialEntries={['/models']}>
            <ToastProvider>
              <Models />
            </ToastProvider>
          </MemoryRouter>,
        );
      });
      await flushMicrotasks();

      const siteFilterItem = root!.root.find((node) => (
        node.type === 'div'
        && typeof node.props.className === 'string'
        && node.props.className.includes('filter-item')
        && typeof node.props.onClick === 'function'
        && collectText(node).includes('站点 A')
      ));

      await act(async () => {
        siteFilterItem.props.onClick();
      });
      await flushMicrotasks();

      const cards = root!.root.findAll((node) => (
        node.type === 'div'
        && typeof node.props.className === 'string'
        && node.props.className.includes('model-card')
        && typeof node.props.onClick === 'function'
      ));
      expect(cards.length).toBeGreaterThan(0);

      await act(async () => {
        cards[0]!.props.onClick();
      });
      await flushMicrotasks();

      const expandedSections = root!.root.findAll((node) => (
        node.type === 'div'
        && typeof node.props.className === 'string'
        && node.props.className.includes('model-card-expand')
      ));
      expect(expandedSections.length).toBe(1);

      const expandedText = collectText(expandedSections[0]!);
      expect(expandedText).toContain('站点 A');
      expect(expandedText).toContain('user-a');
      expect(expandedText).toContain('token-a-1');
      expect(expandedText).not.toContain('站点 B');
      expect(expandedText).not.toContain('user-b');
      expect(expandedText).not.toContain('token-b-1');
    } finally {
      await act(async () => { root?.unmount(); });
    }
  });

  it('re-sorts models using site-scoped counts after selecting a site filter', async () => {
    apiMock.getModelsMarketplace.mockResolvedValue({
      models: [
        {
          name: 'gpt-4o',
          accountCount: 4,
          tokenCount: 4,
          avgLatency: 300,
          successRate: 98,
          description: null,
          tags: [],
          supportedEndpointTypes: [],
          pricingSources: [],
          accounts: [
            {
              id: 1,
              site: '站点 A',
              username: 'user-a-1',
              latency: 300,
              balance: 8,
              tokens: [{ id: 1, name: 'token-a-1', isDefault: true }],
            },
            {
              id: 2,
              site: '站点 B',
              username: 'user-b-1',
              latency: 200,
              balance: 8,
              tokens: [{ id: 2, name: 'token-b-1', isDefault: true }],
            },
            {
              id: 3,
              site: '站点 B',
              username: 'user-b-2',
              latency: 250,
              balance: 8,
              tokens: [{ id: 3, name: 'token-b-2', isDefault: true }],
            },
            {
              id: 4,
              site: '站点 B',
              username: 'user-b-3',
              latency: 260,
              balance: 8,
              tokens: [{ id: 4, name: 'token-b-3', isDefault: true }],
            },
          ],
        },
        {
          name: 'claude-3-5-sonnet',
          accountCount: 2,
          tokenCount: 2,
          avgLatency: 420,
          successRate: 95,
          description: null,
          tags: [],
          supportedEndpointTypes: [],
          pricingSources: [],
          accounts: [
            {
              id: 5,
              site: '站点 A',
              username: 'user-a-2',
              latency: 410,
              balance: 9,
              tokens: [{ id: 5, name: 'token-a-2', isDefault: true }],
            },
            {
              id: 6,
              site: '站点 A',
              username: 'user-a-3',
              latency: 430,
              balance: 9,
              tokens: [{ id: 6, name: 'token-a-3', isDefault: true }],
            },
          ],
        },
      ],
    });

    let root!: WebTestRenderer;

    try {
      await act(async () => {
        root = create(
          <MemoryRouter initialEntries={['/models']}>
            <ToastProvider>
              <Models />
            </ToastProvider>
          </MemoryRouter>,
        );
      });
      await flushMicrotasks();

      const siteFilterItem = root!.root.find((node) => (
        node.type === 'div'
        && typeof node.props.className === 'string'
        && node.props.className.includes('filter-item')
        && typeof node.props.onClick === 'function'
        && collectText(node).includes('站点 A')
      ));

      await act(async () => {
        siteFilterItem.props.onClick();
      });
      await flushMicrotasks();

      const cards = root!.root.findAll((node) => (
        node.type === 'div'
        && typeof node.props.className === 'string'
        && node.props.className.split(' ').includes('model-card')
        && typeof node.props.onClick === 'function'
      ));

      expect(cards.length).toBe(2);
      expect(collectText(cards[0]!)).toContain('claude-3-5-sonnet');
      expect(collectText(cards[1]!)).toContain('gpt-4o');
    } finally {
      await act(async () => { root?.unmount(); });
    }
  });

  it('renders unknown latency instead of falling back to another site latency', async () => {
    apiMock.getModelsMarketplace.mockResolvedValue({
      models: [
        {
          name: 'gpt-4o',
          accountCount: 2,
          tokenCount: 2,
          avgLatency: 680,
          successRate: 93,
          description: null,
          tags: [],
          supportedEndpointTypes: [],
          pricingSources: [],
          accounts: [
            {
              id: 1,
              site: '站点 A',
              username: 'user-a',
              latency: null,
              balance: 12,
              tokens: [{ id: 1, name: 'token-a', isDefault: true }],
            },
            {
              id: 2,
              site: '站点 B',
              username: 'user-b',
              latency: 680,
              balance: 12,
              tokens: [{ id: 2, name: 'token-b', isDefault: true }],
            },
          ],
        },
      ],
    });

    let root!: WebTestRenderer;

    try {
      await act(async () => {
        root = create(
          <MemoryRouter initialEntries={['/models']}>
            <ToastProvider>
              <Models />
            </ToastProvider>
          </MemoryRouter>,
        );
      });
      await flushMicrotasks();

      const siteFilterItem = root!.root.find((node) => (
        node.type === 'div'
        && typeof node.props.className === 'string'
        && node.props.className.includes('filter-item')
        && typeof node.props.onClick === 'function'
        && collectText(node).includes('站点 A')
      ));

      await act(async () => {
        siteFilterItem.props.onClick();
      });
      await flushMicrotasks();

      const latencyBadge = root!.root.find((node) => (
        node.type === 'span'
        && node.props['data-tooltip'] === '平均延迟'
      ));

      expect(String(latencyBadge.props.className || '')).toContain('badge-muted');
      expect(collectText(latencyBadge)).toContain('延迟');
      expect(collectText(latencyBadge)).toContain('—');
      expect(collectText(root!.root)).not.toContain('680ms');
    } finally {
      await act(async () => { root?.unmount(); });
    }
  });
});
