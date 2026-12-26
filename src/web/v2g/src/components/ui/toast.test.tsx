// @vitest-environment jsdom
import { act, fireEvent, screen } from '@testing-library/react';
import { expect, it, vi } from 'vitest';
import { ApiError } from '../../../../api';
import { renderPage, setupPageTests } from '@/testing/page';
import { toast } from './toast';

setupPageTests();

it('报错提示只写中文说明，可以展开原文，展开后不再自动消失', async () => {
  // jsdom 没有 DOMMatrix，浮动提示按下时要用它读位置。
  vi.stubGlobal('DOMMatrix', class { a = 1; b = 0; m41 = 0; m42 = 0; });
  vi.useFakeTimers({ shouldAdvanceTime: true });
  try {
    renderPage(<p>页面</p>);
    act(() => { toast.error(new ApiError(502, 'upstream edge proxy rejected handshake')); });
    expect(await screen.findByText('站点返回了无法识别的错误（HTTP 502）')).toBeTruthy();
    fireEvent.click(screen.getByText('查看原文'));
    await act(() => vi.advanceTimersByTimeAsync(30_000));
    const raw = screen.getByText('upstream edge proxy rejected handshake');
    // 拖动选中原文时不能把提示滑走。
    const pointer = { pointerId: 1, pointerType: 'mouse', button: 0, buttons: 1 };
    fireEvent.pointerDown(raw, { ...pointer, clientX: 0, clientY: 0 });
    for (const clientX of [1, 20, 80, 160]) fireEvent.pointerMove(raw, { ...pointer, clientX, clientY: 0 });
    fireEvent.pointerUp(raw, { ...pointer, clientX: 160, clientY: 0 });
    await act(() => vi.advanceTimersByTimeAsync(1_000));
    expect(screen.getByText('upstream edge proxy rejected handshake')).toBeTruthy();
  } finally {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  }
});

it('已有对应中文的报错不显示查看原文', async () => {
  renderPage(<p>页面</p>);
  act(() => { toast.error('fetch failed'); });
  expect(await screen.findByText('网络连接失败，请检查目标地址、网络或代理设置')).toBeTruthy();
  expect(screen.queryByText('查看原文')).toBeNull();
});
