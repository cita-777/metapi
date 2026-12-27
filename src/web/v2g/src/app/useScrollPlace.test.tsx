// @vitest-environment jsdom
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { useNavigate } from 'react-router-dom';
import { beforeEach, expect, it, vi } from 'vitest';
import { renderPage, setupPageTests } from '@/testing/page';
import { useScrollPlace } from './useScrollPlace';

setupPageTests();

/** jsdom 不排版，用一个数代替页面高度，滚动超过它就停在底部。 */
let height = 0;
let grow = () => {};

beforeEach(() => {
  height = 1000;
  vi.stubGlobal('scrollY', 0);
  vi.stubGlobal('scrollTo', ({ top }: { top: number }) => scrollBy(Math.min(top, height)));
  vi.stubGlobal(
    'ResizeObserver',
    class {
      constructor(notify: () => void) {
        grow = notify;
      }
      observe() {}
      disconnect() {
        grow = () => {};
      }
    },
  );
});

function scrollBy(top: number) {
  vi.stubGlobal('scrollY', top);
  fireEvent.scroll(window);
}

function Shell() {
  const navigate = useNavigate();
  useScrollPlace();
  return (
    <>
      <button onClick={() => void navigate('/logs')}>使用日志</button>
      <button onClick={() => void navigate({ search: 'q=abc' }, { replace: true })}>搜索</button>
      <button onClick={() => void navigate({ search: 'edit=1' }, { state: { drawer: true } })}>打开抽屉</button>
      <button onClick={() => void navigate(-1)}>后退</button>
    </>
  );
}

const go = async (page: ReturnType<typeof renderPage>, name: string, to: string) => {
  fireEvent.click(screen.getByRole('button', { name }));
  await waitFor(() => expect(page.address()).toBe(to));
};

it('打开新页面从顶部开始，后退回到离开时的位置', async () => {
  const page = renderPage(<Shell />, { path: '/tokens' });
  scrollBy(640);
  await go(page, '使用日志', '/logs');
  expect(window.scrollY).toBe(0);
  await go(page, '后退', '/tokens');
  expect(window.scrollY).toBe(640);
});

it('数据读出来以前页面不够高，变高后再滚过去；用户自己动了就停手', async () => {
  const page = renderPage(<Shell />, { path: '/tokens' });
  scrollBy(640);
  await go(page, '使用日志', '/logs');
  height = 100;
  await go(page, '后退', '/tokens');
  expect(window.scrollY).toBe(100);
  height = 1000;
  grow();
  expect(window.scrollY).toBe(640);
  fireEvent.wheel(window);
  scrollBy(200);
  grow();
  expect(window.scrollY).toBe(200);
});

it('同一页里搜索、开关抽屉都不动，离开再回来还是原处', async () => {
  const page = renderPage(<Shell />, { path: '/tokens' });
  scrollBy(300);
  await go(page, '搜索', '/tokens?q=abc');
  await go(page, '打开抽屉', '/tokens?edit=1');
  expect(window.scrollY).toBe(300);
  scrollBy(420);
  await go(page, '后退', '/tokens?q=abc');
  expect(window.scrollY).toBe(420);
  await go(page, '使用日志', '/logs');
  await go(page, '后退', '/tokens?q=abc');
  expect(window.scrollY).toBe(420);
});
