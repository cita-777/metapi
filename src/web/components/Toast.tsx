import React, { createContext, useContext, useState, useCallback, useEffect, useMemo, useRef } from 'react';

type ToastType = 'success' | 'error' | 'info';

interface Toast {
  id: number;
  type: ToastType;
  message: string;
}

interface ToastContextValue {
  toast: (type: ToastType, message: string) => void;
  success: (message: string) => void;
  error: (message: string) => void;
  info: (message: string) => void;
}

const ToastContext = createContext<ToastContextValue | null>(null);

export function useToast() {
  const ctx = useContext(ToastContext);
  if (!ctx) throw new Error('useToast must be used within ToastProvider');
  return ctx;
}

const icons: Record<ToastType, React.ReactNode> = {
  success: <svg width="18" height="18" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2.5} d="M5 13l4 4L19 7" /></svg>,
  error: <svg width="18" height="18" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2.5} d="M6 18L18 6M6 6l12 12" /></svg>,
  info: <svg width="18" height="18" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2.5} d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z" /></svg>,
};

function ToastItem({ toast, remove }: { toast: Toast; remove: (id: number) => void }) {
  const [exiting, setExiting] = useState(false);
  useEffect(() => {
    const timer = exiting
      ? setTimeout(() => remove(toast.id), 250)
      : setTimeout(() => setExiting(true), 3200);
    return () => clearTimeout(timer);
  }, [exiting, remove, toast.id]);

  return (
    <div
      className={`toast toast-${toast.type} ${exiting ? 'toast-exit' : ''}`}
      role="button"
      tabIndex={0}
      onClick={() => setExiting(true)}
      onKeyDown={(event) => {
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault();
          setExiting(true);
        }
      }}
      style={{ cursor: 'pointer' }}
    >
      <span aria-hidden="true" style={{ flexShrink: 0, marginTop: 1 }}>{icons[toast.type]}</span>
      <span style={{ fontSize: 13, lineHeight: 1.5 }}>{toast.message}</span>
      <div className="toast-progress" aria-hidden="true" />
    </div>
  );
}

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const idRef = useRef(0);

  const removeToast = useCallback((id: number) => {
    setToasts(prev => prev.filter(t => t.id !== id));
  }, []);

  const addToast = useCallback((type: ToastType, message: string) => {
    const id = ++idRef.current;
    setToasts(prev => [...prev, { id, type, message }]);
  }, []);

  const success = useCallback((msg: string) => addToast('success', msg), [addToast]);
  const error = useCallback((msg: string) => addToast('error', msg), [addToast]);
  const info = useCallback((msg: string) => addToast('info', msg), [addToast]);

  // Keep the context object stable so effect dependencies on `useToast()` do not refire
  // every time the toast list changes.
  const value = useMemo<ToastContextValue>(() => ({
    toast: addToast,
    success,
    error,
    info,
  }), [addToast, error, info, success]);

  return (
    <ToastContext.Provider value={value}>
      {children}
      <div className="toast-container" role="status" aria-live="polite" aria-atomic="false">
        {toasts.map(t => <ToastItem key={t.id} toast={t} remove={removeToast} />)}
      </div>
    </ToastContext.Provider>
  );
}
