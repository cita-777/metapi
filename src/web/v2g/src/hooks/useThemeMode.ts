import { useSyncExternalStore } from 'react';
const listeners = new Set<() => void>();
let observer: MutationObserver | undefined;
const snapshot = () => typeof document !== 'undefined' && document.documentElement.classList.contains('dark');
function subscribe(listener: () => void) {
  listeners.add(listener);
  if (!observer && typeof MutationObserver !== 'undefined') {
    observer = new MutationObserver(() => listeners.forEach(notify => notify()));
    observer.observe(document.documentElement, { attributes:true, attributeFilter:['class','data-theme'] });
  }
  return () => { listeners.delete(listener); if (!listeners.size) { observer?.disconnect(); observer=undefined; } };
}
export function useThemeMode() { return useSyncExternalStore(subscribe, snapshot, () => false); }
