// @vitest-environment jsdom
import { act, StrictMode } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import CenteredModal from './CenteredModal.js';
import MobileDrawer from './MobileDrawer.js';

describe('overlay lifecycle', () => {
  let root: Root;
  let trigger: HTMLButtonElement;

  beforeEach(() => {
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    root = createRoot(document.createElement('div'));
    trigger = document.body.appendChild(document.createElement('button'));
    trigger.focus();
  });

  afterEach(() => {
    act(() => root.unmount());
    trigger.remove();
    vi.unstubAllGlobals();
  });

  it.each([CenteredModal, MobileDrawer])('moves focus inside on open and restores it on close: $name', (Surface) => {
    const render = (open: boolean) => act(() => {
      root.render(<StrictMode>
        <Surface open={open} onClose={() => {}} title="标题">
          <button type="button">操作</button>
        </Surface>
      </StrictMode>);
    });
    render(false);
    render(true);
    const panel = document.querySelector('[role="dialog"]')!;
    expect(panel.contains(document.activeElement)).toBe(true);
    expect(panel.getAttribute('aria-modal')).toBe('true');
    render(false);
    expect(document.activeElement).toBe(trigger);
    render(true);
    expect(panel.contains(document.activeElement)).toBe(true);
  });

  it('skips disabled controls and preserves an explicit autofocus target', () => {
    const render = (autoFocus: boolean) => act(() => {
      root.render(
        <CenteredModal key={String(autoFocus)} open title="选择" showCloseButton={false} onClose={() => {}}>
          <button disabled />
          <button>操作</button>
          <input autoFocus={autoFocus} />
        </CenteredModal>,
      );
    });
    render(false);
    expect(document.activeElement?.textContent).toBe('操作');
    render(true);
    expect(document.activeElement?.tagName).toBe('INPUT');
    render(false);
    expect(document.activeElement?.textContent).toBe('操作');
  });

  it('keeps focus in the remaining drawer when overlays close out of order', () => {
    const render = (modal: boolean, drawer: boolean) => act(() => {
      root.render(<>
        <CenteredModal open={modal} title="选择" onClose={() => {}}>内容</CenteredModal>
        <MobileDrawer open={drawer} onClose={() => {}}>详情</MobileDrawer>
      </>);
    });
    render(true, false);
    render(true, true);
    render(false, true);
    const remaining = document.querySelectorAll('[role="dialog"]:not([inert])');
    expect(remaining).toHaveLength(1);
    expect(remaining[0].textContent).toContain('详情');
    expect(remaining[0].contains(document.activeElement)).toBe(true);
    render(false, false);
    expect(document.querySelector('[role="dialog"]:not([inert])')).toBeNull();
  });
});
