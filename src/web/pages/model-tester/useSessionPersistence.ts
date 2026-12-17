import { useCallback, useLayoutEffect, useRef } from 'react';
import {
  MODEL_TESTER_STORAGE_KEY,
  serializeModelTesterSession,
  type ModelTesterSessionState,
} from '../helpers/modelTesterSession.js';

const SAVE_INTERVAL_MS = 250;

export function useSessionPersistence() {
  const pending = useRef<ModelTesterSessionState | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const discard = useCallback(() => {
    if (timer.current !== null) clearTimeout(timer.current);
    timer.current = null;
    pending.current = null;
  }, []);

  const flush = useCallback(() => {
    const session = pending.current;
    if (!session) return;
    discard();
    localStorage.setItem(MODEL_TESTER_STORAGE_KEY, serializeModelTesterSession(session));
  }, [discard]);

  useLayoutEffect(() => {
    if (typeof window !== 'undefined') window.addEventListener('pagehide', flush);
    return () => {
      if (typeof window !== 'undefined') window.removeEventListener('pagehide', flush);
      flush();
    };
  }, [flush]);

  const schedule = useCallback((session: ModelTesterSessionState) => {
    pending.current = session;
    // 后续分块只替换快照，持续输出时也按期保存。
    if (timer.current === null) timer.current = setTimeout(flush, SAVE_INTERVAL_MS);
  }, [flush]);

  const clear = useCallback(() => {
    discard();
    localStorage.removeItem(MODEL_TESTER_STORAGE_KEY);
  }, [discard]);

  return { schedule, clear };
}
