// @vitest-environment jsdom
import { act, fireEvent, screen } from '@testing-library/react';
import { expect, it, vi } from 'vitest';
import { copied, renderPage, setupPageTests } from '@/testing/page';
import { CopyButton } from './CopyButton';

setupPageTests();

const press = () => fireEvent.click(screen.getByRole('button', { name: '复制密钥' }));

/** 浏览器不让写剪贴板。 */
function denyClipboard() {
  Object.defineProperty(navigator, 'clipboard', {
    configurable: true,
    value: { writeText: () => Promise.reject(new DOMException('没有权限', 'NotAllowedError')) },
  });
}

it('点了才读取内容，复制好以后在原处说明，过一会儿收起', async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  const read = vi.fn(async () => 'sk-full');
  renderPage(<CopyButton aria-label="复制密钥" value={read} />);
  expect(read).not.toHaveBeenCalled();
  press();
  expect(await screen.findByText('已复制')).toBeTruthy();
  expect(copied()).toEqual(['sk-full']);
  await act(() => vi.advanceTimersByTimeAsync(2_000));
  expect(screen.queryByText('已复制')).toBeNull();
});

it('读取中标为忙碌，不能重复点击，复制完成后恢复可用', async () => {
  let finish!: (text: string) => void;
  const read = vi.fn(() => new Promise<string>((resolve) => { finish = resolve; }));
  renderPage(<CopyButton aria-label="复制密钥" value={read} />);
  press();
  const button = screen.getByRole<HTMLButtonElement>('button', { name: '复制密钥' });
  expect(button.getAttribute('aria-busy')).toBe('true');
  expect(button.disabled).toBe(true);
  press();
  expect(read).toHaveBeenCalledOnce();
  finish('sk-full');
  expect(await screen.findByText('已复制')).toBeTruthy();
  expect(button.hasAttribute('aria-busy')).toBe(false);
  expect(button.disabled).toBe(false);
  expect(copied()).toEqual(['sk-full']);
});

it('没读到内容时写明原因，不说已复制', async () => {
  renderPage(<CopyButton aria-label="复制密钥" value={() => Promise.reject(new Error('密钥已被删除'))} />);
  press();
  expect((await screen.findByRole('alert')).textContent).toBe('密钥已被删除');
  expect(copied()).toEqual([]);
  expect(screen.queryByText('已复制')).toBeNull();
});

it('浏览器不让写剪贴板时提示手动复制', async () => {
  denyClipboard();
  renderPage(<CopyButton aria-label="复制密钥" value="sk-full" />);
  press();
  expect(await screen.findByText('未能访问剪贴板，请手动复制')).toBeTruthy();
});

it('能把内容显示出来时，交给 blocked 而不只是提示', async () => {
  denyClipboard();
  const blocked = vi.fn();
  renderPage(<CopyButton aria-label="复制密钥" value={async () => 'sk-full'} blocked={blocked} />);
  press();
  await vi.waitFor(() => expect(blocked).toHaveBeenCalledWith('sk-full'));
  expect(screen.queryByText('未能访问剪贴板，请手动复制')).toBeNull();
});
