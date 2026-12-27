// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, expect, it, vi } from 'vitest';
import { ToastProvider } from '../components/Toast.js';
import TokenRoutes from './TokenRoutes.js';

const preview = vi.hoisted(() => vi.fn());
vi.mock('../api.js', () => ({ api: {
  getRoutesSummary: async () => [{
    id: 1, modelPattern: 'demo-chat', enabled: true, channelCount: 1, enabledChannelCount: 1,
    siteNames: ['示例站点'], routingStrategy: 'weighted', decisionSnapshot: null,
  }],
  getRouteChannels: async () => [{
    id: 11, accountId: 101, tokenId: null, priority: 0, weight: 1, enabled: true,
    account: { username: '示例用户' }, site: { name: '示例站点' },
  }],
  getModelTokenCandidates: async () => ({ models: {} }),
  getRouteWideDecisionsBatch: preview,
} }));

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it('手机路由详情按指定协议显示通道原因，取消指定后回到通用视图', async () => {
  vi.stubGlobal('innerWidth', 375);
  vi.stubGlobal('IntersectionObserver', class { observe() {} disconnect() {} unobserve() {} });
  const reason = 'chat 协议支持情况未知，仅同协议，已排除';
  preview.mockResolvedValue({ decisions: { 1: { candidates: [
    { channelId: 11, eligible: false, probability: 0, reason, protocolDisposition: 'excluded' },
  ] } } });
  render(<MemoryRouter><ToastProvider><TokenRoutes /></ToastProvider></MemoryRouter>);
  fireEvent.click(await screen.findByRole('button', { name: '详情' }));
  const select = await screen.findByRole('combobox', { name: '模拟请求协议' });
  expect(preview).not.toHaveBeenCalled();
  fireEvent.click(select);
  fireEvent.click(screen.getByRole('option', { name: 'Chat Completions' }));
  expect(await screen.findByText(reason)).toBeTruthy();
  expect(preview).toHaveBeenCalledWith([1], { protocol: 'chat' }, expect.anything());
  fireEvent.click(select);
  fireEvent.click(screen.getByRole('option', { name: '不指定协议' }));
  expect(screen.queryByText(reason)).toBeNull();
  expect(preview).toHaveBeenCalledTimes(1);
});
