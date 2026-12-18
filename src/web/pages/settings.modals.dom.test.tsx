// @vitest-environment jsdom
import { act, StrictMode, type ReactNode } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api } from '../api.js';
import ChangeKeyModal from '../components/ChangeKeyModal.js';
import MobileDrawer from '../components/MobileDrawer.js';
import { ToastProvider } from '../components/Toast.js';
import FactoryResetModal from './settings/FactoryResetModal.js';
import ModelAvailabilityProbeConfirmModal from './settings/ModelAvailabilityProbeConfirmModal.js';

vi.mock('../api.js', () => ({ api: { changeAuthToken: vi.fn() } }));

describe('settings dialogs', () => {
  let root: Root;
  let trigger: HTMLButtonElement;
  const onClose = vi.fn();
  const onConfirm = vi.fn();

  beforeEach(() => {
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    root = createRoot(document.createElement('div'));
    trigger = document.body.appendChild(document.createElement('button'));
    trigger.focus();
  });

  afterEach(() => {
    act(() => root.unmount());
    trigger.remove();
    vi.clearAllMocks();
    vi.unstubAllGlobals();
  });

  function render(modal: ReactNode, drawer = false) {
    act(() => root.render(
      <StrictMode>
        <ToastProvider>
          {modal}
          <MobileDrawer open={drawer} onClose={() => {}}>详情</MobileDrawer>
        </ToastProvider>
      </StrictMode>,
    ));
  }

  const changeKey = (open: boolean) => <ChangeKeyModal open={open} onClose={onClose} />;
  const reset = (open: boolean, saving = false) => (
    <FactoryResetModal
      open={open}
      factoryResetting={saving}
      factoryResetSecondsLeft={3}
      adminToken=""
      onClose={onClose}
      onConfirm={onConfirm}
    />
  );
  const probe = (open: boolean, saving = false) => (
    <ModelAvailabilityProbeConfirmModal
      open={open}
      saving={saving}
      confirmText="我确认"
      confirmationInput="我确认"
      onConfirmationInputChange={() => {}}
      onClose={onClose}
      onConfirm={onConfirm}
    />
  );

  describe.each([
    { title: '修改管理员 Token', modal: changeKey, first: 'input[placeholder="输入当前 Token"]' },
    { title: '确认重新初始化系统', modal: reset, first: 'button.btn-ghost' },
    { title: '确认开启批量测活', modal: probe, first: 'textarea' },
  ])('$title', ({ title, modal, first }) => {
    it('labels the dialog, focuses the first control and restores focus after backdrop dismissal', () => {
      render(modal(false));
      render(modal(true));
      const panel = document.querySelector<HTMLElement>('[role="dialog"]')!;
      expect(panel.getAttribute('aria-modal')).toBe('true');
      expect(document.getElementById(panel.getAttribute('aria-labelledby')!)?.textContent).toBe(title);
      expect(document.activeElement).toBe(panel.querySelector(first));

      act(() => {
        panel.click();
        panel.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
      });
      expect(onClose).not.toHaveBeenCalled();
      act(() => panel.closest<HTMLElement>('.modal-backdrop')!.click());
      expect(onClose).toHaveBeenCalledTimes(1);
      render(modal(false));
      expect(document.activeElement).toBe(trigger);
    });

    it('keeps the drawer interactive when it outlives the dialog', () => {
      render(modal(true));
      expect(document.activeElement?.closest('[role="dialog"]')).toBeTruthy();
      render(modal(true), true);
      render(modal(false), true);
      const remaining = document.querySelectorAll('[role="dialog"]:not([inert])');
      expect(remaining).toHaveLength(1);
      expect(remaining[0].textContent).toContain('详情');
      expect(remaining[0].contains(document.activeElement)).toBe(true);
      render(modal(false));
      expect(document.querySelector('[role="dialog"]:not([inert])')).toBeNull();
    });
  });

  it.each([reset, probe])('blocks dismissal and confirmation while saving: $name', (modal) => {
    render(modal(true, true));
    const backdrop = document.querySelector<HTMLElement>('.modal-backdrop')!;
    act(() => {
      backdrop.click();
      backdrop.querySelector<HTMLButtonElement>('.btn-ghost')!.click();
      backdrop.querySelector<HTMLButtonElement>('.btn-danger')!.click();
    });
    expect(onClose).not.toHaveBeenCalled();
    expect(onConfirm).not.toHaveBeenCalled();
  });

  it('associates the probe warning with the dialog and announces saving', () => {
    render(probe(true));
    const panel = document.querySelector('[role="dialog"]')!;
    expect(document.getElementById(panel.getAttribute('aria-describedby')!)?.textContent).toContain('我确认');
    expect(panel.getAttribute('aria-busy')).toBe('false');
    render(probe(true, true));
    expect(panel.getAttribute('aria-busy')).toBe('true');
  });

  it('validates the change form and closes after a successful update', async () => {
    vi.mocked(api.changeAuthToken).mockResolvedValueOnce({ success: true });
    render(changeKey(true));
    const submit = document.querySelector<HTMLButtonElement>('.modal-footer .btn-primary')!;
    act(() => submit.click());
    expect(document.body.textContent).toContain('请填写所有字段');
    expect(api.changeAuthToken).not.toHaveBeenCalled();
    const inputs = document.querySelectorAll<HTMLInputElement>('.modal-body input');
    const values = ['旧值', '用于测试的新值', '用于测试的新值'];
    act(() => {
      inputs.forEach((input, index) => {
        Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(input, values[index]);
        input.dispatchEvent(new Event('input', { bubbles: true }));
      });
    });
    await act(async () => submit.click());
    expect(api.changeAuthToken).toHaveBeenCalledWith(values[0], values[1]);
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});
