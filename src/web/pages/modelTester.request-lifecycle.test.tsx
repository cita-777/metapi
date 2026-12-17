import { act, create, type ReactTestRenderer } from 'react-test-renderer';
import { collectText } from '../test-utils/renderer.js';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import ModelTester from './ModelTester.js';
import DebugPanel from './model-tester/DebugPanel.js';
import ConversationComposer from './model-tester/ConversationComposer.js';
import { DEFAULT_INPUTS, DEFAULT_MODE_STATE, DEFAULT_PARAMETER_ENABLED, DEBUG_TABS, MODEL_TESTER_STORAGE_KEY, serializeModelTesterSession } from './helpers/modelTesterSession.js';

const { apiMock } = vi.hoisted(() => ({ apiMock: {
  getModelsMarketplace: vi.fn(), getRoutes: vi.fn(), getRouteDecision: vi.fn(),
  startProxyTestJob: vi.fn(), getProxyTestJob: vi.fn(), deleteProxyTestJob: vi.fn(),
  proxyTestStream: vi.fn(), proxyTest: vi.fn(), getProxyFileContentDataUrl: vi.fn(),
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
  const clear = () => root!.root.findAllByType('button').find(button => collectText(button) === '清除')!.props.onClick();
  const mount = async () => { await act(async () => { root = create(<ModelTester />); }); };
  const send = async () => {
    await act(async () => { composer().props.onInputChange('hello again'); });
    await act(async () => { void composer().props.onSend(); });
  };

  describe('session persistence', () => {
    const readSession = () => JSON.parse(localStorage.getItem(MODEL_TESTER_STORAGE_KEY)!);
    beforeEach(() => {
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
      vi.stubGlobal('window', new EventTarget());
    });
    afterEach(() => {
      vi.restoreAllMocks();
      vi.useRealTimers();
    });

    it('saves the latest stream delta on schedule, pagehide and unmount', async () => {
      const session = readSession();
      session.inputs.stream = true;
      localStorage.setItem(MODEL_TESTER_STORAGE_KEY, JSON.stringify(session));
      const write = vi.spyOn(localStorage, 'setItem');
      let source!: ReadableStreamDefaultController<Uint8Array>;
      apiMock.proxyTestStream.mockResolvedValue(new Response(new ReadableStream<Uint8Array>({
        start(controller) { source = controller; },
      })));
      const events: string[] = [];
      const emit = async (content: string) => {
        const data = content === '[DONE]' ? content : JSON.stringify({ choices: [{ delta: { content } }] });
        events.push(data);
        await act(async () => {
          source.enqueue(new TextEncoder().encode('data: ' + data + '\n\n'));
          if (data === '[DONE]') source.close();
        });
      };

      await mount();
      await send();
      await emit('第一');
      vi.advanceTimersByTime(249);
      await emit('段');
      expect(write).not.toHaveBeenCalled();
      vi.advanceTimersByTime(1);
      expect(write).toHaveBeenCalledOnce();
      expect(readSession().messages.at(-1).content).toBe('第一段');

      await emit('\n第二段');
      window.dispatchEvent(new Event('pagehide'));
      expect(readSession().messages.at(-1).content).toBe('第一段\n第二段');
      vi.advanceTimersByTime(250);
      expect(write).toHaveBeenCalledTimes(2);

      await emit(' ✅');
      await emit('[DONE]');
      expect(root!.root.findByType(DebugPanel).props.debugTabContent).toBe(events.join('\n'));
      act(() => root!.unmount());
      expect(readSession().messages.at(-1)).toMatchObject({ content: '第一段\n第二段 ✅', status: 'complete' });
      expect(vi.getTimerCount()).toBe(0);
      expect(write).toHaveBeenCalledTimes(3);
    });

    it('flushes the latest draft when the page is hidden before the save timer runs', async () => {
      const page = Object.assign(new EventTarget(), { visibilityState: 'visible' });
      vi.stubGlobal('document', page);
      const write = vi.spyOn(localStorage, 'setItem');
      await mount();
      act(() => { composer().props.onInputChange('latest draft'); });
      page.dispatchEvent(new Event('visibilitychange'));
      expect(write).not.toHaveBeenCalled();

      page.visibilityState = 'hidden';
      page.dispatchEvent(new Event('visibilitychange'));
      expect(readSession().input).toBe('latest draft');
      window.dispatchEvent(new Event('pagehide'));
      vi.advanceTimersByTime(250);
      expect(write).toHaveBeenCalledOnce();
    });

    it('never restores a discarded draft when clear and unmount happen together', async () => {
      await mount();
      act(() => { composer().props.onInputChange('discard me'); });
      act(() => {
        clear();
        root!.unmount();
      });
      vi.advanceTimersByTime(250);
      expect(localStorage.getItem(MODEL_TESTER_STORAGE_KEY)).toBeNull();
    });
  });

  it.each([false, true])('reports failed Responses streams after partial output (raw proxy: %s)', async (customRequestMode) => {
    const session = JSON.parse(localStorage.getItem(MODEL_TESTER_STORAGE_KEY)!);
    session.inputs.stream = true;
    session.customRequestMode = customRequestMode;
    session.customRequestBody = JSON.stringify({ model: 'gpt-4o-mini', stream: true, messages: [{ role: 'user', content: 'hello' }] });
    localStorage.setItem(MODEL_TESTER_STORAGE_KEY, JSON.stringify(session));
    apiMock.proxyTestStream.mockResolvedValue(new Response([
      { type: 'response.output_text.delta', delta: 'partial output' },
      { type: 'response.failed', response: { status: 'failed', error: { message: 'upstream overloaded' } } },
    ].map(event => `data: ${JSON.stringify(event)}\n\n`).join(''), { headers: { 'Content-Type': 'text/event-stream' } }));
    await mount(); await send();
    expect(apiMock.proxyTestStream).toHaveBeenCalledOnce();
    expect(state()).toBe('error');
    expect(JSON.stringify(root!.toJSON())).toContain('upstream overloaded');
  });

  it.each(['stop', 'clear', 'continue'])('keeps ownership while an attachment upload is pending: %s', async (action) => {
    const session = JSON.parse(localStorage.getItem(MODEL_TESTER_STORAGE_KEY)!);
    session.conversationFiles = [{ localId: 'draft', name: 'notes.txt', mimeType: 'text/plain', dataUrl: 'data:text/plain;base64,aGVsbG8=', status: 'pending' }];
    localStorage.setItem(MODEL_TESTER_STORAGE_KEY, JSON.stringify(session));
    const upload = deferred<{ id: string }>();
    apiMock.proxyTest.mockReturnValue(upload.promise);
    apiMock.startProxyTestJob.mockResolvedValue({ jobId: 'uploaded-request' });
    await mount(); await send();
    expect(apiMock.proxyTest).toHaveBeenCalledOnce();
    expect(state()).toBe('working');
    await act(async () => {
      if (action === 'stop') await composer().props.onStop();
      else if (action === 'clear') clear();
    });
    if (action === 'stop') expect(composer().props.conversationFiles[0].status).toBe('pending');
    await act(async () => { upload.resolve({ id: 'file_metapi_123' }); });
    if (action === 'continue') {
      expect(apiMock.startProxyTestJob).toHaveBeenCalledOnce();
      expect(state()).toBe('working');
    } else {
      expect(apiMock.startProxyTestJob).not.toHaveBeenCalled();
      expect(state()).toBe('idle');
      if (action === 'stop') expect(composer().props.conversationFiles[0].status).toBe('pending');
    }
  });

  it('does not dispatch a stopped replay after its local attachment resolves', async () => {
    const session = JSON.parse(localStorage.getItem(MODEL_TESTER_STORAGE_KEY)!);
    session.inputs.protocol = 'gemini';
    session.messages = [{ id: 'replay', role: 'user', content: 'read attachment', status: 'complete', createAt: Date.now(), parts: [{ type: 'input_file', fileId: 'file-metapi-123', filename: 'notes.txt', mimeType: 'text/plain' }] }];
    localStorage.setItem(MODEL_TESTER_STORAGE_KEY, JSON.stringify(session));
    const file = deferred<{ data: string }>();
    apiMock.getProxyFileContentDataUrl.mockReturnValue(file.promise);
    await mount();
    await act(async () => { root!.root.findAllByType('button').find(button => collectText(button) === '重试' && !button.props.disabled)!.props.onClick(); });
    expect(apiMock.getProxyFileContentDataUrl).toHaveBeenCalledWith('file-metapi-123');
    await act(async () => { await composer().props.onStop(); });
    await act(async () => { file.resolve({ data: 'data:text/plain;base64,aGVsbG8=' }); });
    expect(apiMock.proxyTest).not.toHaveBeenCalled();
    expect(apiMock.proxyTestStream).not.toHaveBeenCalled();
    expect(state()).toBe('idle');
  });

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
