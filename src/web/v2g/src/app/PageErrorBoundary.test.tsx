// @vitest-environment jsdom
import { useState } from 'react';
import { fireEvent, screen } from '@testing-library/react';
import { beforeEach, expect, it, vi } from 'vitest';
import { renderPage, setupPageTests } from '@/testing/page';
import { PageErrorBoundary } from './PageErrorBoundary';

setupPageTests();
// React 会把捕获到的错误再打印一遍。
beforeEach(() => void vi.spyOn(console, 'error').mockImplementation(() => {}));

const state = { error: null as Error | null };
function Child() {
  if (state.error) throw state.error;
  return <p>页面内容</p>;
}

it('页面出错时说明原因，修好后可以重试', () => {
  state.error = new Error('读取字段失败');
  renderPage(<PageErrorBoundary resetKey="/a"><Child /></PageErrorBoundary>);
  expect(screen.getByRole('alert').textContent).toContain('读取字段失败');
  expect(screen.getByText('返回仪表盘').closest('a')?.getAttribute('href')).toBe('/');
  state.error = null;
  fireEvent.click(screen.getByRole('button', { name: '重试' }));
  expect(screen.getByText('页面内容')).toBeTruthy();
});

it('切换到别的页面后自动恢复', () => {
  state.error = new Error('出错');
  function Shell() {
    const [path, setPath] = useState('/a');
    return (
      <>
        <button
          onClick={() => {
            state.error = null;
            setPath('/b');
          }}
        >
          去别的页面
        </button>
        <PageErrorBoundary resetKey={path}><Child /></PageErrorBoundary>
      </>
    );
  }
  renderPage(<Shell />);
  expect(screen.getByRole('alert')).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: '去别的页面' }));
  expect(screen.getByText('页面内容')).toBeTruthy();
});

it.each([
  'Failed to fetch dynamically imported module: https://app.example.test/a.js',
  'Importing a module script failed.',
  'Unable to preload CSS for /assets/a.css',
])('页面文件没有加载到时，建议刷新：%s', (message) => {
  state.error = new Error(message);
  renderPage(<PageErrorBoundary resetKey="/a"><Child /></PageErrorBoundary>);
  expect(screen.getByText('页面没有加载成功')).toBeTruthy();
  expect(screen.getByRole('button', { name: '刷新页面' })).toBeTruthy();
  expect(screen.queryByText(/dynamically/)).toBeNull();
});
