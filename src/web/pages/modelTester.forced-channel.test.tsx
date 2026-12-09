import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, create, type ReactTestRenderer } from 'react-test-renderer';
import { collectText, flushMicrotasks } from '../test-utils/renderer.js';
import ModelTester from './ModelTester.js';
import ConversationComposer from './model-tester/ConversationComposer.js';
import {
  DEBUG_TABS,
  DEFAULT_INPUTS,
  DEFAULT_MODE_STATE,
  DEFAULT_PARAMETER_ENABLED,
  MODEL_TESTER_STORAGE_KEY,
  serializeModelTesterSession,
} from './helpers/modelTesterSession.js';

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    getModelsMarketplace: vi.fn(),
    getRoutes: vi.fn(),
    getRouteDecision: vi.fn(),
    startProxyTestJob: vi.fn(),
    getProxyTestJob: vi.fn(),
    deleteProxyTestJob: vi.fn(),
  },
}));

vi.mock('../api.js', () => ({
  api: apiMock,
}));

vi.mock('../authSession.js', () => ({
  clearAuthSession: vi.fn(),
  getAuthToken: vi.fn(() => null),
}));

vi.mock('./model-tester/ConversationComposer.js', () => ({
  default: () => null,
}));

vi.mock('./model-tester/DebugPanel.js', () => ({
  default: () => null,
}));

vi.mock('../components/useAnimatedVisibility.js', () => ({
  useAnimatedVisibility: () => ({ shouldRender: false, isVisible: false }),
}));

vi.mock('../components/useIsMobile.js', () => ({
  useIsMobile: () => false,
}));

vi.mock('../i18n.js', () => ({
  tr: (value: string) => value,
}));

describe('ModelTester fixed channel behavior', () => {
  const originalLocalStorage = globalThis.localStorage;

  beforeEach(() => {
    vi.clearAllMocks();
    apiMock.getModelsMarketplace.mockResolvedValue({
      models: [
        { name: 'gpt-4o-mini' },
      ],
    });
    apiMock.getRoutes.mockResolvedValue([]);
    apiMock.getRouteDecision.mockResolvedValue({
      decision: {
        candidates: [
          {
            channelId: 77,
            accountId: 12,
            username: 'tester',
            siteName: 'site-a',
            tokenName: 'default',
            priority: 0,
            eligible: true,
            reason: 'ok',
          },
        ],
      },
    });

    apiMock.startProxyTestJob.mockResolvedValue({ jobId: 'fixed-channel-job' });
    apiMock.getProxyTestJob.mockResolvedValue({ status: 'succeeded', result: { content: 'ok' } });
    apiMock.deleteProxyTestJob.mockResolvedValue(undefined);

    const session = serializeModelTesterSession({
      input: 'ping',
      inputs: {
        ...DEFAULT_INPUTS,
        model: 'gpt-4o-mini',
      },
      parameterEnabled: DEFAULT_PARAMETER_ENABLED,
      messages: [],
      conversationFiles: [],
      pendingPayload: null,
      pendingJobId: null,
      forcedChannelId: 77,
      customRequestMode: false,
      customRequestBody: '',
      showDebugPanel: false,
      activeDebugTab: DEBUG_TABS.PREVIEW,
      modeState: DEFAULT_MODE_STATE,
    });

    const storage = new Map<string, string>([
      [MODEL_TESTER_STORAGE_KEY, session],
    ]);

    vi.stubGlobal('localStorage', {
      getItem: vi.fn((key: string) => storage.get(key) ?? null),
      setItem: vi.fn((key: string, value: string) => {
        storage.set(key, value);
      }),
      removeItem: vi.fn((key: string) => {
        storage.delete(key);
      }),
    });
  });

  afterEach(() => {
    if (originalLocalStorage) {
      vi.stubGlobal('localStorage', originalLocalStorage);
    } else {
      vi.unstubAllGlobals();
    }
    vi.clearAllMocks();
  });

  it('sends the restored fixed channel after initial model hydration', async () => {
    let root!: ReactTestRenderer;

    try {
      await act(async () => {
        root = create(<ModelTester />);
      });
      await vi.waitFor(async () => {
        await flushMicrotasks(3);
        expect(apiMock.getRouteDecision).toHaveBeenCalledTimes(1);
        expect(apiMock.getRouteDecision).toHaveBeenCalledWith('gpt-4o-mini');
        expect(collectText(root.root)).toContain('已固定到通道 #77，失败不会自动切换。');
      });
      await act(async () => { await root.root.findByType(ConversationComposer).props.onSend(); });
      expect(apiMock.startProxyTestJob).toHaveBeenCalledWith(expect.objectContaining({ forcedChannelId: 77 }));
    } finally {
      root?.unmount();
    }
  });
});
