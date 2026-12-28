// @vitest-environment jsdom
import { useRef, useState } from 'react';
import { fireEvent, screen } from '@testing-library/react';
import { expect, it } from 'vitest';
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
