// @vitest-environment jsdom
import { act } from 'react';
import { createRoot } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { MODEL_TESTER_STORAGE_KEY, type ModelTesterSessionState } from '../helpers/modelTesterSession.js';
import { useSessionPersistence } from './useSessionPersistence.js';

function Harness({ onReady }: { onReady: (api: ReturnType<typeof useSessionPersistence>) => void }) {
  const api = useSessionPersistence();
  onReady(api);
  return null;
}

describe('useSessionPersistence', () => {
  let store: Map<string, string>;
  let shouldThrowOnSet = false;
  let shouldThrowOnRemove = false;

  beforeEach(() => {
    (globalThis as Record<string, unknown>).IS_REACT_ACT_ENVIRONMENT = true;
    vi.useFakeTimers();
    store = new Map();
    shouldThrowOnSet = false;
    shouldThrowOnRemove = false;
    vi.stubGlobal('localStorage', {
      getItem: (key: string) => store.get(key) ?? null,
      setItem: (key: string, value: string) => {
        if (shouldThrowOnSet) throw new Error('QuotaExceededError');
        store.set(key, value);
      },
      removeItem: (key: string) => {
        if (shouldThrowOnRemove) throw new Error('SecurityError');
        store.delete(key);
      },
      clear: () => {
        store.clear();
      },
    });
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('preserves pending snapshot when localStorage.setItem throws and retries on pagehide', () => {
    let api!: ReturnType<typeof useSessionPersistence>;
    const container = document.createElement('div');
    document.body.appendChild(container);
    const root = createRoot(container);

    act(() => {
      root.render(<Harness onReady={(next) => { api = next; }} />);
    });

    const session = { messages: [{ role: 'user', content: 'hello' }] } as unknown as ModelTesterSessionState;
    shouldThrowOnSet = true;

    act(() => {
      api.schedule(session);
      vi.advanceTimersByTime(250);
    });

    expect(store.get(MODEL_TESTER_STORAGE_KEY)).toBeUndefined();

    shouldThrowOnSet = false;
    act(() => {
      window.dispatchEvent(new Event('pagehide'));
    });

    expect(store.get(MODEL_TESTER_STORAGE_KEY)).toContain('hello');

    expect(api.clear()).toBe(true);
    expect(store.get(MODEL_TESTER_STORAGE_KEY)).toBeUndefined();

    shouldThrowOnRemove = true;
    expect(api.clear()).toBe(false);

    act(() => {
      root.unmount();
    });
    container.remove();
  });
});
