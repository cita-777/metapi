// @vitest-environment jsdom
import { act } from 'react';
import { expect, it, vi } from 'vitest';
import { buttonByText, enclosingGrid, renderPage, resizeViewport } from '../test-utils/renderer.js';
import ModelTester from './ModelTester.js';

vi.mock('../api.js', () => ({
  api: {
    getModelsMarketplace: async () => ({ models: [] }),
    getRoutes: async () => [],
  },
}));

it('桌面并排的对话、设置和调试面板在手机上按阅读顺序排列', async () => {
  const page = await renderPage(<ModelTester />);
  const search = page.querySelector<HTMLInputElement>('[placeholder="搜索模型（支持名称片段）"]')!;
  const settings = search.closest<HTMLElement>('.card')!;
  const chat = buttonByText(page, '添加文件').closest<HTMLElement>('.card')!;
  const shell = enclosingGrid(settings);
  expect(shell.style.gridTemplateColumns).toBe('340px minmax(0, 1fr)');
  await act(async () => buttonByText(page, '显示调试').click());
  const debug = buttonByText(shell, '预览').closest<HTMLElement>('.card')!;
  expect(debug.textContent).toContain('时间线');
  expect(shell.style.gridTemplateColumns).toBe('340px minmax(0, 1fr) 360px');

  await act(async () => page.querySelector<HTMLButtonElement>('[role="combobox"][aria-label="对话"]')!.click());
  await act(async () => buttonByText(page, '视频查询/删除').click());
  const videoFields = enclosingGrid(page.querySelector('[placeholder="输入 public video id"]')!);
  expect(videoFields.style.gridTemplateColumns).toBe('1fr 160px');
  expect(search.parentElement!.style.flexDirection).toBe('row');
  expect([chat.style.order, settings.style.order, debug.style.order]).toEqual(['0', '0', '0']);

  await resizeViewport(390);
  expect(shell.style.gridTemplateColumns).toBe('1fr');
  expect(videoFields.style.gridTemplateColumns).toBe('1fr');
  expect(search.parentElement!.style.flexDirection).toBe('column');
  expect([chat.style.order, settings.style.order, debug.style.order]).toEqual(['1', '2', '3']);
});
