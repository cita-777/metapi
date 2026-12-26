// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';
import { ToastProvider } from '../components/Toast.js';
import Sites from './Sites.js';

const { getSites } = vi.hoisted(() => ({ getSites: vi.fn() }));
vi.mock('../api.js', () => ({
  api: {
    getSites,
    getSiteCheckinPresets: async () => [],
    getSiteDisabledModels: async () => ({ models: [] }),
    getSiteAvailableModels: async () => ({ models: [] }),
    detectSite: async () => ({ platform: 'openrouter', initializationPresetId: 'openrouter' }),
    addSite: async ({ externalCheckinUrl }: { externalCheckinUrl?: string }) => {
      if (externalCheckinUrl) throw new Error('外部签到地址无效');
      return { id: 1 };
    },
    updateSite: async (_id: number, { externalCheckinUrl }: { externalCheckinUrl?: string }) => {
      if (externalCheckinUrl !== '') throw new Error('仍有旧签到地址');
      return { id: 1 };
    },
  },
}));

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const official = 'https://openrouter.ai/api/v1';
const manual = /^OpenRouter API Key/;
const preset = /^OpenRouter 自动填充/;
const checkin = /外部签到\/福利站点 URL/;

async function openEditor(edit = false) {
  vi.stubGlobal('scrollTo', vi.fn());
  getSites.mockResolvedValue(edit ? [{
    id: 1, name: '网关', platform: 'openrouter', url: official, status: 'active',
    externalCheckinUrl: 'https://legacy.example.test',
  }] : []);
  render(<MemoryRouter><ToastProvider><Sites /></ToastProvider></MemoryRouter>);
  fireEvent.click(await screen.findByRole('button', { name: edit ? '编辑' : '+ 添加站点' }));
  return screen.getByPlaceholderText<HTMLInputElement>(/^准确主站点 URL/);
}

function selectPlatform(name: RegExp) {
  fireEvent.click(screen.getByRole('combobox', { name: /平台类型|OpenRouter|DeepSeek|new-api/ }));
  fireEvent.click(screen.getByRole('option', { name }));
}

it.each([manual, preset])('旧版选择 %s 时保留用户输入的地址，切走也不清除', async (option) => {
  const url = await openEditor();
  const custom = 'https://relay.example.test/api/v1';
  fireEvent.change(url, { target: { value: custom } });
  fireEvent.change(screen.getByPlaceholderText(checkin), { target: { value: '无效地址' } });
  selectPlatform(option);
  expect(url.value).toBe(custom);
  selectPlatform(/^new-api/);
  expect(url.value).toBe(custom);
  expect(screen.getByPlaceholderText<HTMLInputElement>(checkin).value).toBe('');
});

it('旧版切换平台时可以替换预设地址，切离 OpenRouter 时清除自动填入的官方地址', async () => {
  const url = await openEditor();
  selectPlatform(/^DeepSeek \/ OpenAI/);
  selectPlatform(manual);
  expect(url.value).toBe(official);
  selectPlatform(/^new-api/);
  expect(url.value).toBe('');
  fireEvent.change(url, { target: { value: official } });
  selectPlatform(manual);
  selectPlatform(/^new-api/);
  expect(url.value).toBe(official);
});

it.each([manual, preset, '自动检测'] as const)('旧版通过 %s 选择 OpenRouter 后不提交隐藏的无效签到地址', async (option) => {
  const url = await openEditor();
  fireEvent.change(screen.getByPlaceholderText('站点名称'), { target: { value: '网关' } });
  fireEvent.change(screen.getByPlaceholderText(checkin), { target: { value: '无效地址' } });
  if (option === '自动检测') {
    fireEvent.change(url, { target: { value: official } });
    fireEvent.click(screen.getByRole('button', { name: option }));
    await screen.findByRole('combobox', { name: 'OpenRouter' });
  } else {
    selectPlatform(option);
  }
  expect(screen.queryByPlaceholderText(checkin)).toBeNull();
  fireEvent.click(screen.getByRole('button', { name: '保存站点' }));
  expect(await screen.findByText('站点 "网关" 已添加')).toBeTruthy();
});

it('旧版编辑 OpenRouter 时能看到并清除保存过的签到地址', async () => {
  await openEditor(true);
  const input = screen.getByPlaceholderText<HTMLInputElement>(checkin);
  expect(input.value).toBe('https://legacy.example.test');
  fireEvent.change(input, { target: { value: '' } });
  fireEvent.click(screen.getByRole('button', { name: '保存修改' }));
  expect(await screen.findByText('站点 "网关" 已更新')).toBeTruthy();
});

it.each(['/v1', '/api', '/relay'])('旧版 OpenRouter 的 %s 路径不显示通用面板提示', async (path) => {
  const url = await openEditor();
  selectPlatform(manual);
  fireEvent.change(url, { target: { value: 'https://relay.example.test' + path } });
  expect(screen.queryByText(/检测到常见 API 路径后缀|请确认主站点 URL/)).toBeNull();
  selectPlatform(/^new-api/);
  expect(screen.getByText(/检测到常见 API 路径后缀|请确认主站点 URL/)).toBeTruthy();
});
