// @vitest-environment jsdom
import { act, fireEvent, screen } from '@testing-library/react';
import { expect, it, vi } from 'vitest';
import { renderPage, setupPageTests } from '@/testing/page';
import { RowFailure } from './RowFailure';

setupPageTests();

const show = (retry = () => {}) =>
  renderPage(<RowFailure failure={{ what: '没有停用', error: '数据库正忙', retry }} />);

it('写得下时只有“重试”一个按钮', () => {
  const retry = vi.fn();
  show(retry);
  expect(screen.getByRole('alert').textContent).toContain('没有停用：数据库正忙');
  const [button, ...others] = screen.getAllByRole('button');
  expect(others).toEqual([]);
  fireEvent.click(button!);
  expect(retry).toHaveBeenCalledTimes(1);
});

it('写不下时点一下看全，再点一下收起', () => {
  // jsdom 不排版，直接当作文字比这一行宽。
  vi.spyOn(Element.prototype, 'scrollWidth', 'get').mockReturnValue(400);
  show();
  const reason = screen.getByRole('button', { name: /^没有停用：数据库正忙/ });
  expect(reason.getAttribute('aria-expanded')).toBe('false');
  fireEvent.click(reason);
  expect(reason.getAttribute('aria-expanded')).toBe('true');
  fireEvent.click(reason);
  expect(reason.getAttribute('aria-expanded')).toBe('false');
});

it('行宽变化时重新判断截断，展开后即使变宽也能收起', () => {
  const listeners = new Set<() => void>();
  vi.stubGlobal('ResizeObserver', class {
    constructor(private resize: () => void) {}
    observe() { listeners.add(this.resize); }
    disconnect() { listeners.delete(this.resize); }
  });
  vi.spyOn(Element.prototype, 'scrollWidth', 'get').mockReturnValue(400);
  const width = vi.spyOn(Element.prototype, 'clientWidth', 'get').mockReturnValue(500);
  const resize = (size: number) => {
    width.mockReturnValue(size);
    act(() => listeners.forEach((update) => update()));
  };
  show();
  const reason = () => screen.queryByRole('button', { name: /^没有停用：数据库正忙/ });
  expect(reason()).toBeNull();
  resize(200);
  expect(reason()?.getAttribute('aria-expanded')).toBe('false');
  resize(500);
  expect(reason()).toBeNull();
  resize(200);
  fireEvent.click(reason()!);
  resize(500);
  expect(reason()?.getAttribute('aria-expanded')).toBe('true');
  fireEvent.click(reason()!);
  expect(reason()).toBeNull();
});
