// @vitest-environment jsdom
import { act, fireEvent, screen } from '@testing-library/react';
import { expect, it, vi } from 'vitest';
import { ApiError } from '../../../../api';
import { renderPage, setupPageTests } from '@/testing/page';
import { toast } from './toast';

setupPageTests();

it('报错提示只写中文说明，可以展开原文，展开后不再自动消失', async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  try {
    renderPage(<p>页面</p>);
    act(() => { toast.error(new ApiError(502, 'upstream edge proxy rejected handshake')); });
    expect(await screen.findByText('站点返回了无法识别的错误（HTTP 502）')).toBeTruthy();
    fireEvent.click(screen.getByText('查看原文'));
    await act(() => vi.advanceTimersByTimeAsync(30_000));
    expect(screen.getByText('upstream edge proxy rejected handshake')).toBeTruthy();
  } finally {
    vi.useRealTimers();
  }
});

it('已有对应中文的报错不显示查看原文', async () => {
  renderPage(<p>页面</p>);
  act(() => { toast.error('fetch failed'); });
  expect(await screen.findByText('网络连接失败，请检查目标地址、网络或代理设置')).toBeTruthy();
  expect(screen.queryByText('查看原文')).toBeNull();
});
