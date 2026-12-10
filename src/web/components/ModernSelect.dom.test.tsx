// @vitest-environment jsdom
import { act } from 'react';
import { createRoot } from 'react-dom/client';
import { describe, expect, it, vi } from 'vitest';
import ModernSelect from './ModernSelect.js';
import CenteredModal from './CenteredModal.js';

describe('ModernSelect browser event propagation', () => {
  it('preserves the containing modal during composition and dismisses the menu before the modal', async () => {
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    const host = document.createElement('div');
    document.body.appendChild(host);
    const root = createRoot(host);
    const onClose = vi.fn();
    try {
      await act(async () => root.render(
        <CenteredModal open onClose={onClose} title="模型选择" closeOnEscape>
          <ModernSelect searchable value="a" onChange={vi.fn()} options={[{ value: 'a', label: '模型 A' }]} />
        </CenteredModal>,
      ));
      expect(document.querySelector('.modal-backdrop')?.parentElement).toBe(document.body);
      const trigger = document.querySelector<HTMLButtonElement>('.modal-content [role="combobox"]')!;
      await act(async () => trigger.click());
      const input = document.querySelector<HTMLInputElement>('.modal-content input')!;
      input.focus();
      for (const init of [{ isComposing: true }, { keyCode: 229 }]) {
        await act(async () => { input.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, ...init })); });
        expect(trigger.getAttribute('aria-expanded')).toBe('true');
        expect(onClose).not.toHaveBeenCalled();
      }
      await act(async () => { input.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true })); });
      expect(trigger.getAttribute('aria-expanded')).toBe('false');
      expect(onClose).not.toHaveBeenCalled();
      await act(async () => { trigger.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true })); });
      expect(onClose).toHaveBeenCalledTimes(1);
    } finally {
      await act(async () => root.unmount());
      host.remove();
      vi.unstubAllGlobals();
    }
  });

  it('keeps existing unlabelled callers named while preferring an explicit field name', async () => {
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    const host = document.createElement('div');
    document.body.appendChild(host);
    const root = createRoot(host);
    const options = [{ value: 'a', label: '模型 A' }];
    try {
      await act(async () => root.render(<ModernSelect value="a" onChange={vi.fn()} options={options} />));
      expect(host.querySelector('[role="combobox"]')?.getAttribute('aria-label')).toBe('模型 A');
      await act(async () => root.render(<ModernSelect value="" placeholder="选择模型" onChange={vi.fn()} options={options} />));
      expect(host.querySelector('[role="combobox"]')?.getAttribute('aria-label')).toBe('选择模型');
      await act(async () => root.render(<ModernSelect aria-label="请求模型" value="a" onChange={vi.fn()} options={options} />));
      expect(host.querySelector('[role="combobox"]')?.getAttribute('aria-label')).toBe('请求模型');
    } finally {
      await act(async () => root.unmount());
      host.remove();
      vi.unstubAllGlobals();
    }
  });

  it('keeps the menu open when composing Escape bubbles to document, then closes normally', async () => {
    vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
    const host = document.createElement('div');
    document.body.appendChild(host);
    const root = createRoot(host);
    const onChange = vi.fn();
    try {
      await act(async () => root.render(<ModernSelect searchable aria-label="模型" value="a" onChange={onChange}
        options={[{ value: 'a', label: '模型 A' }, { value: 'b', label: '模型 B' }]} />));
      const trigger = host.querySelector<HTMLButtonElement>('[role="combobox"]')!;
      await act(async () => trigger.click());
      const input = host.querySelector<HTMLInputElement>('input')!;
      input.focus();
      for (const init of [{ isComposing: true }, { keyCode: 229 }]) {
        await act(async () => { input.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, ...init })); });
        expect(trigger.getAttribute('aria-expanded')).toBe('true');
        expect(document.activeElement).toBe(input);
      }
      await act(async () => { input.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true })); });
      expect(trigger.getAttribute('aria-expanded')).toBe('false');
      expect(document.activeElement).toBe(trigger);
      expect(onChange).not.toHaveBeenCalled();
    } finally {
      await act(async () => root.unmount());
      host.remove();
      vi.unstubAllGlobals();
    }
  });
});
