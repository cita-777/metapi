import { act, create, type ReactTestRenderer, type ReactTestInstance } from 'react-test-renderer';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ModelTester from './ModelTester.js';
import ConversationComposer from './model-tester/ConversationComposer.js';
import { DEFAULT_INPUTS, DEFAULT_MODE_STATE, DEFAULT_PARAMETER_ENABLED, DEBUG_TABS, MODEL_TESTER_STORAGE_KEY, serializeModelTesterSession } from './helpers/modelTesterSession.js';

const { apiMock } = vi.hoisted(() => ({ apiMock: {
  getModelsMarketplace: vi.fn(), getRoutes: vi.fn(), getRouteDecision: vi.fn(),
  startProxyTestJob: vi.fn(), getProxyTestJob: vi.fn(), deleteProxyTestJob: vi.fn(),
} }));
vi.mock('../api.js', () => ({ api: apiMock }));
vi.mock('./model-tester/ConversationComposer.js', () => ({ default: () => null }));
vi.mock('./model-tester/DebugPanel.js', () => ({ default: () => null }));
vi.mock('../components/useAnimatedVisibility.js', () => ({ useAnimatedVisibility: () => ({ shouldRender: false, isVisible: false }) }));
vi.mock('../components/useIsMobile.js', () => ({ useIsMobile: () => false }));
vi.mock('../i18n.js', () => ({ tr: (text: string) => text }));

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (error: Error) => void;
  const promise = new Promise<T>((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}
function text(node: ReactTestInstance): string {
  return node.children.map(child => typeof child === 'string' ? child : text(child)).join('');
}
describe('ModelTester request ownership', () => {
  let root: ReactTestRenderer | undefined;
  beforeEach(() => {
    vi.resetAllMocks();
    apiMock.getModelsMarketplace.mockResolvedValue({ models: [{ name: 'gpt-4o-mini' }] });
    apiMock.getRoutes.mockResolvedValue([]);
    apiMock.getRouteDecision.mockResolvedValue({ decision: { candidates: [] } });
    apiMock.deleteProxyTestJob.mockResolvedValue(undefined);
    apiMock.getProxyTestJob.mockImplementation(() => new Promise(() => {}));
    const storage = new Map([[MODEL_TESTER_STORAGE_KEY, serializeModelTesterSession({
      input: 'hello', inputs: { ...DEFAULT_INPUTS, model: 'gpt-4o-mini', stream: false },
      parameterEnabled: DEFAULT_PARAMETER_ENABLED, messages: [], conversationFiles: [],
      pendingPayload: null, pendingJobId: null, forcedChannelId: null, customRequestMode: false,
      customRequestBody: '', showDebugPanel: false, activeDebugTab: DEBUG_TABS.PREVIEW, modeState: DEFAULT_MODE_STATE,
    })]]);
    vi.stubGlobal('localStorage', {
      getItem: (key: string) => storage.get(key) ?? null,
      setItem: (key: string, value: string) => storage.set(key, value),
      removeItem: (key: string) => storage.delete(key),
    });
  });
  afterEach(() => { act(() => root?.unmount()); vi.unstubAllGlobals(); });
  const composer = () => root!.root.findByType(ConversationComposer);
  const state = () => root!.root.findByProps({ className: 'pi-status' }).props['data-pi-state'];
  const clear = () => root!.root.findAllByType('button').find(button => text(button) === '清除')!.props.onClick();
  const mount = async () => { await act(async () => { root = create(<ModelTester />); }); };
  const send = async () => {
    await act(async () => { composer().props.onInputChange('hello again'); });
    await act(async () => { void composer().props.onSend(); });
  };

  it.each(['clear', 'stop', 'unmount'])('discards and deletes a late job after %s', async (action) => {
    const pending = deferred<{ jobId: string }>();
    apiMock.startProxyTestJob.mockReturnValue(pending.promise);
    await mount();
    await send();
    expect(state()).toBe('working');
    act(() => {
      if (action === 'clear') clear();
      else if (action === 'stop') void composer().props.onStop();
      else root!.unmount();
    });
    await act(async () => { pending.resolve({ jobId: 'orphan' }); });
    expect(apiMock.deleteProxyTestJob).toHaveBeenCalledWith('orphan');
    expect(apiMock.getProxyTestJob).not.toHaveBeenCalled();
    if (action !== 'unmount') expect(state()).toBe('idle');
  });

  it('ignores a cleared creation failure after a newer request starts', async () => {
    const old = deferred<{ jobId: string }>();
    apiMock.startProxyTestJob.mockReturnValueOnce(old.promise).mockResolvedValueOnce({ jobId: 'new' });
    await mount(); await send();
    act(clear);
    await send();
    await act(async () => { old.reject(new Error('old failure')); });
    expect(state()).toBe('working');
    expect(JSON.stringify(root!.toJSON())).not.toContain('old failure');
    expect(apiMock.getProxyTestJob).toHaveBeenCalledWith('new');
  });

  it('finishing deletion of a stopped job cannot reset a newer request', async () => {
    const deletion = deferred<void>();
    const completion = deferred<unknown>();
    apiMock.startProxyTestJob.mockResolvedValueOnce({ jobId: 'old' }).mockResolvedValueOnce({ jobId: 'new' });
    apiMock.deleteProxyTestJob.mockReturnValueOnce(deletion.promise);
    apiMock.getProxyTestJob.mockImplementation((id: string) => id === 'new' ? completion.promise : new Promise(() => {}));
    await mount(); await send();
    await act(async () => { void composer().props.onStop(); });
    expect(state()).toBe('idle');
    act(clear);
    await send();
    await act(async () => { deletion.resolve(); });
    expect(state()).toBe('working');
    await act(async () => { completion.resolve({ status: 'succeeded', result: { content: 'new reply' } }); });
    expect(state()).toBe('success');
  });
});
