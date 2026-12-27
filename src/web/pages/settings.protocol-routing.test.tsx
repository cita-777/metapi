// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';
import { ToastProvider } from '../components/Toast.js';
import Settings from './Settings.js';

const { read, save } = vi.hoisted(() => ({ read: vi.fn(), save: vi.fn() }));
vi.mock('../api.js', () => ({ api: {
  getAuthInfo: async () => ({}), getRuntimeSettings: read, updateRuntimeSettings: save,
  getRuntimeDatabaseConfig: async () => ({}), getBrandList: async () => ({}),
  getModelTokenCandidates: async () => ({}),
} }));
vi.mock('./settings/UpdateCenterSection.js', () => ({ default: () => null }));

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it('窄屏默认沿用原策略，失败保留选择并可重试，重新打开显示保存结果', async () => {
  vi.stubGlobal('innerWidth', 375);
  read.mockResolvedValueOnce({ disableCrossProtocolFallback: true })
    .mockResolvedValueOnce({ protocolRoutingMode: 'strict', disableCrossProtocolFallback: true });
  save.mockRejectedValueOnce(new Error('协议选路保存失败')).mockResolvedValueOnce({ success: true });
  const open = () => render(<MemoryRouter><ToastProvider><Settings /></ToastProvider></MemoryRouter>);
  const view = open();
  const selection = await screen.findByRole('combobox', { name: '协议选路' });
  expect(selection.textContent).toContain('沿用现状');
  fireEvent.click(selection);
  fireEvent.click(screen.getByRole('option', { name: /优先同协议/ }));
  expect(selection.textContent).toContain('优先同协议');
  fireEvent.click(selection);
  fireEvent.click(screen.getByRole('option', { name: /仅同协议/ }));
  expect(screen.getByText(/未知.*模型详情/)).toBeTruthy();
  expect(screen.getByRole('checkbox', { name: /失败时不尝试其他协议/, checked: true })).toBeTruthy();
  const submit = screen.getByRole('button', { name: '保存路由策略' });
  fireEvent.click(submit);
  expect(await screen.findByText('协议选路保存失败')).toBeTruthy();
  expect(selection.textContent).toContain('仅同协议');
  fireEvent.click(submit);
  expect(await screen.findByText('路由策略已保存')).toBeTruthy();
  expect(save).toHaveBeenLastCalledWith(expect.objectContaining({
    protocolRoutingMode: 'strict', disableCrossProtocolFallback: true,
  }));
  view.unmount();
  open();
  expect((await screen.findByRole('combobox', { name: '协议选路' })).textContent).toContain('仅同协议');
});
