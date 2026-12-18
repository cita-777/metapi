import { useEffect, useRef } from 'react';

type FocusOrigin = { previous: Element | null };
const locks = new WeakMap<HTMLElement, { origins: Set<FocusOrigin>; overflow: string }>();

export function useOverlayLifecycle(active: boolean) {
  const ref = useRef<HTMLDivElement>(null);
  const wasActiveRef = useRef(false);
  const capturedOpenerRef = useRef<Element | null>(null);

  if (active && !wasActiveRef.current && typeof document !== 'undefined') {
    capturedOpenerRef.current = document.activeElement;
  }
  wasActiveRef.current = active;

  useEffect(() => {
    if (!active || typeof document === 'undefined' || !document.body) return;
    const panel = ref.current;
    const body = document.body;
    const lock = locks.get(body) ?? { origins: new Set<FocusOrigin>(), overflow: body.style.overflow };
    locks.set(body, lock);
    const previous = capturedOpenerRef.current && (!panel || !panel.contains(capturedOpenerRef.current))
      ? capturedOpenerRef.current
      : document.activeElement;
    const origin: FocusOrigin = { previous };
    lock.origins.add(origin);
    body.style.overflow = 'hidden';

    if (panel && !panel.contains(document.activeElement)) {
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
      lock.origins.delete(origin);
      // If a lower overlay closes first, its opener becomes the upper overlay's return target.
      for (const remaining of lock.origins) {
        if (panel?.contains(remaining.previous)) remaining.previous = origin.previous;
      }
      if (lock.origins.size === 0) {
        body.style.overflow = lock.overflow;
        locks.delete(body);
      }
      const focused = body.ownerDocument?.activeElement;
      const previous = origin.previous;
      if (panel && (focused === body || panel.contains(focused)) && previous instanceof HTMLElement
        && previous.isConnected && !panel.contains(previous) && !previous.closest('[inert]')) {
        previous.focus({ preventScroll: true });
      }
    };
  }, [active]);

  return ref;
}
