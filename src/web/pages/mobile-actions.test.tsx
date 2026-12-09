// @vitest-environment jsdom
import { readFileSync } from 'node:fs';
import { expect, it, vi } from 'vitest';
import { installStylesheet, renderDom } from '../test-utils/renderer.js';
import CenteredModal from '../components/CenteredModal.js';
import ResponsiveBatchActionBar from '../components/ResponsiveBatchActionBar.js';

const stylesheet = readFileSync('src/web/index.css', 'utf8');

function zIndex(element: Element) {
  const value = getComputedStyle(element).zIndex;
  const variable = /^var\((--[\w-]+)\)$/.exec(value);
  return Number.parseInt(variable ? getComputedStyle(document.documentElement).getPropertyValue(variable[1]) : value, 10);
}

it('弹窗遮罩显示在手机批量操作栏上方', async () => {
  installStylesheet(stylesheet);
  const page = await renderDom(<>
    <ResponsiveBatchActionBar isMobile info="已选 1 项"><button>批量删除</button></ResponsiveBatchActionBar>
    <CenteredModal open title="确认删除" onClose={vi.fn()}>删除选中的项目？</CenteredModal>
  </>);
  const bar = page.querySelector('.mobile-actions-bar')!;
  const backdrop = document.querySelector('.modal-backdrop')!;
  expect(zIndex(backdrop)).toBeGreaterThan(zIndex(bar));
});
