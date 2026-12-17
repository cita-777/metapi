import { useEffect, useRef } from 'react';

const locks = new WeakMap<HTMLElement, { count: number; overflow: string }>();

export function useOverlayLifecycle(active: boolean) {
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!active || typeof document === 'undefined' || !document.body) return;
    const panel = ref.current;
    const body = document.body;
    const lock = locks.get(body) ?? { count: 0, overflow: body.style.overflow };
    locks.set(body, lock);
    lock.count++;
    body.style.overflow = 'hidden';

    const previous = document.activeElement;
    if (panel && !panel.contains(previous)) {
      const controls = panel.querySelectorAll<HTMLElement>(
        'button, input, select, textarea, a[href], [tabindex], [contenteditable="true"]',
      );
      for (const control of controls) {
        if (control.tabIndex < 0 || control.matches(':disabled') || control.closest('[inert], [hidden]')) continue;
        control.focus({ preventScroll: true });
        if (panel.contains(document.activeElement)) break;
      }
      if (!panel.contains(document.activeElement)) panel.focus({ preventScroll: true });
    }

    return () => {
      if (--lock.count === 0) {
        body.style.overflow = lock.overflow;
        locks.delete(body);
      }
      const focused = body.ownerDocument?.activeElement;
      if (panel && (focused === body || panel.contains(focused)) && previous instanceof HTMLElement
        && previous.isConnected && !panel.contains(previous) && !previous.closest('[inert]')) {
        previous.focus({ preventScroll: true });
      }
    };
  }, [active]);

  return ref;
}
