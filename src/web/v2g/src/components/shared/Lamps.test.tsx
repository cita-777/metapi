// @vitest-environment jsdom
import { fireEvent, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { renderPage, setupPageTests } from '@/testing/page';
import { LampBoard, LampMatrix, type LampItem } from './Lamps';

setupPageTests();

const ITEMS: LampItem[] = [
  { id: 'a', name: '主力', state: 'on', status: '可用', level: 0.8 },
  { id: 'b', name: '备用', state: 'warn', status: '变慢', level: 0.4 },
];

function touchTap(element: HTMLElement) {
  fireEvent.pointerDown(element, { pointerType: 'touch' });
  fireEvent.pointerEnter(element, { pointerType: 'touch' });
  fireEvent.pointerLeave(element, { pointerType: 'touch' });
  fireEvent.click(element, { detail: 1 });
}

describe('状态灯板', () => {
  it('触屏第一次点只切换读数，点别的灯也只切换读数，再点同一根才打开', () => {
    const onActive = vi.fn();
    const onOpen = vi.fn();
    renderPage(<LampBoard label="连接" items={ITEMS} onActive={onActive} onOpen={onOpen} />);
    const first = screen.getByRole('button', { name: '主力，可用' });
    const second = screen.getByRole('button', { name: '备用，变慢' });

    touchTap(first);
    expect(onActive).toHaveBeenLastCalledWith(ITEMS[0]);
    expect(onOpen).not.toHaveBeenCalled();

    touchTap(second);
    expect(onActive).toHaveBeenLastCalledWith(ITEMS[1]);
    expect(onOpen).not.toHaveBeenCalled();

    touchTap(second);
    expect(onOpen).toHaveBeenCalledTimes(1);
    expect(onOpen).toHaveBeenLastCalledWith(ITEMS[1]);

    // 失焦后重置，再次点击同一根会重新先切换读数。
    fireEvent.blur(second);
    expect(onActive).toHaveBeenLastCalledWith(null);
    touchTap(second);
    expect(onOpen).toHaveBeenCalledTimes(1);
    expect(onActive).toHaveBeenLastCalledWith(ITEMS[1]);
  });

  it('鼠标悬停切换读数，点击一次直接打开', () => {
    const onActive = vi.fn();
    const onOpen = vi.fn();
    renderPage(<LampBoard label="连接" items={ITEMS} onActive={onActive} onOpen={onOpen} />);
    const board = screen.getByRole('group', { name: '连接' });
    const first = screen.getByRole('button', { name: '主力，可用' });

    fireEvent.pointerEnter(first, { pointerType: 'mouse' });
    expect(onActive).toHaveBeenLastCalledWith(ITEMS[0]);
    fireEvent.pointerLeave(board, { pointerType: 'mouse' });
    expect(onActive).toHaveBeenLastCalledWith(null);

    fireEvent.pointerDown(first, { pointerType: 'mouse' });
    fireEvent.click(first, { detail: 1 });
    expect(onOpen).toHaveBeenCalledTimes(1);
    expect(onOpen).toHaveBeenLastCalledWith(ITEMS[0]);
  });

  it('键盘方向键移动焦点和读数，键盘触发直接打开', () => {
    const onActive = vi.fn();
    const onOpen = vi.fn();
    renderPage(<LampBoard label="连接" items={ITEMS} onActive={onActive} onOpen={onOpen} />);
    const board = screen.getByRole('group', { name: '连接' });
    const first = screen.getByRole('button', { name: '主力，可用' });
    const second = screen.getByRole('button', { name: '备用，变慢' });

    // 即使刚用触屏点过，键盘触发的 click（detail === 0）依然直接打开。
    touchTap(first);
    expect(onOpen).not.toHaveBeenCalled();

    fireEvent.keyDown(board, { key: 'ArrowRight' });
    expect(document.activeElement).toBe(second);
    expect(onActive).toHaveBeenLastCalledWith(ITEMS[1]);

    fireEvent.click(second, { detail: 0 });
    expect(onOpen).toHaveBeenCalledTimes(1);
    expect(onOpen).toHaveBeenLastCalledWith(ITEMS[1]);
  });

  it('筛选模式下触屏点一次直接切换', () => {
    const onActive = vi.fn();
    const onOpen = vi.fn();
    renderPage(<LampBoard label="品牌" items={ITEMS} selected={null} onActive={onActive} onOpen={onOpen} />);

    touchTap(screen.getByRole('button', { name: '主力，可用' }));
    expect(onOpen).toHaveBeenCalledTimes(1);
    expect(onOpen).toHaveBeenLastCalledWith(ITEMS[0]);
  });

  it('灯阵在触屏上也是第一次点切换读数，再点同一盏才打开', () => {
    const onActive = vi.fn();
    const onOpen = vi.fn();
    renderPage(<LampMatrix label="路由" items={ITEMS} onActive={onActive} onOpen={onOpen} />);
    const first = screen.getByRole('button', { name: '主力，可用' });

    touchTap(first);
    expect(onActive).toHaveBeenLastCalledWith(ITEMS[0]);
    expect(onOpen).not.toHaveBeenCalled();

    touchTap(first);
    expect(onOpen).toHaveBeenCalledTimes(1);
    expect(onOpen).toHaveBeenLastCalledWith(ITEMS[0]);
  });
});
