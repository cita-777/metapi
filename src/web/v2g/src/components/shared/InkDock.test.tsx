// @vitest-environment jsdom
import { useRef, useState } from 'react';
import { fireEvent, screen } from '@testing-library/react';
import { expect, it, vi } from 'vitest';
import { renderPage, setupPageTests } from '@/testing/page';
import { InkDock } from './InkDock';

setupPageTests();

function Page() {
  const [picking, setPicking] = useState(true);
  const opener = useRef<HTMLButtonElement>(null);
  return (
    <>
      <button ref={opener}>批量选择</button>
      <input aria-label="搜索" />
      {picking && (
        <InkDock label="批量操作" start="已选 1" returnTo={opener}>
          <button onClick={() => setPicking(false)}>停用</button>
        </InkDock>
      )}
    </>
  );
}

it.each([
  ['在右边只露出一角', 20],
  ['在左边只露出一角', 140],
  ['右边缘落在渐隐区', 64],
])('按钮%s时，键盘聚焦会把它完整滚入操作条', (_case, offset) => {
  renderPage(<Page />);
  const action = screen.getByRole('button', { name: '停用' });
  const strip = action.parentElement!;
  // jsdom 没有布局。中段宽 100，按钮占内容的 100 到 160，两侧各有 8 像素渐隐。
  strip.style.padding = '0 8px';
  strip.scrollLeft = offset;
  vi.spyOn(strip, 'getBoundingClientRect').mockReturnValue(new DOMRect(0, 0, 100, 44));
  vi.spyOn(action, 'getBoundingClientRect').mockReturnValue(new DOMRect(100 - offset, 0, 60, 32));

  action.focus();
  expect(strip.scrollLeft).toBeGreaterThanOrEqual(160 - (100 - 8));
  expect(strip.scrollLeft).toBeLessThanOrEqual(100 - 8);
});

it.each([
  ['在操作条里时回到打开它的按钮', '停用', '批量选择'],
  ['已经在别处时不动', '搜索', '搜索'],
])('操作条收起时，焦点%s', (_case, from, to) => {
  renderPage(<Page />);
  const control = (name: string) => screen.queryByRole('button', { name }) ?? screen.getByRole('textbox', { name });
  control(from).focus();
  fireEvent.click(control('停用'));
  expect(screen.queryByRole('toolbar')).toBeNull();
  expect(document.activeElement).toBe(control(to));
});
