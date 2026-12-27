// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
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
  vi.clearAllMocks();
  vi.unstubAllGlobals();
});

const open = () => render(<MemoryRouter><ToastProvider><Settings /></ToastProvider></MemoryRouter>);

it.each([
  { mode: 'prefer', label: '优先同协议' },
  { mode: undefined, label: '沿用现状' },
])('只改失败回退开关时不回写页面载入时的协议选路（$label）', async ({ mode, label }) => {
  read.mockResolvedValueOnce({ protocolRoutingMode: mode, disableCrossProtocolFallback: false });
  save.mockResolvedValueOnce({ success: true });
  open();
  expect((await screen.findByRole('combobox', { name: '协议选路' })).textContent).toContain(label);
  fireEvent.click(screen.getByRole('checkbox', { name: /失败时不尝试其他协议/ }));
  fireEvent.click(screen.getByRole('button', { name: '保存路由策略' }));
  await screen.findByText('路由策略已保存');
  expect(save.mock.calls[0][0]).toMatchObject({ disableCrossProtocolFallback: true });
  expect(save.mock.calls[0][0]).not.toHaveProperty('protocolRoutingMode');
});

it('恢复默认失败后可以重试，保存成功后改回已保存的模式不再提交', async () => {
  read.mockResolvedValueOnce({ protocolRoutingMode: 'strict' });
  save.mockResolvedValueOnce({ success: false, message: '保存失败' })
    .mockResolvedValueOnce({ success: true }).mockResolvedValueOnce({ success: true });
  open();
  const selection = await screen.findByRole('combobox', { name: '协议选路' });
  const select = (name: string) => {
    fireEvent.click(selection);
    fireEvent.click(screen.getByRole('option', { name }));
  };
  const submit = screen.getByRole('button', { name: '保存路由策略' });
  select('沿用现状');
  fireEvent.click(submit);
  await screen.findByText('保存失败');
  fireEvent.click(submit);
  await screen.findByText('路由策略已保存');
  expect(save.mock.calls[0][0]).toMatchObject({ protocolRoutingMode: 'default' });
  expect(save.mock.calls[1][0]).toMatchObject({ protocolRoutingMode: 'default' });
  select('优先同协议');
  select('沿用现状');
  await act(async () => { fireEvent.click(submit); });
  expect(save.mock.calls[2][0]).not.toHaveProperty('protocolRoutingMode');
});

it('窄屏默认沿用原策略，失败保留选择并可重试，重新打开显示保存结果', async () => {
  vi.stubGlobal('innerWidth', 375);
  read.mockResolvedValueOnce({ disableCrossProtocolFallback: true })
    .mockResolvedValueOnce({ protocolRoutingMode: 'strict', disableCrossProtocolFallback: true });
  save.mockRejectedValueOnce(new Error('协议选路保存失败')).mockResolvedValueOnce({ success: true });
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
