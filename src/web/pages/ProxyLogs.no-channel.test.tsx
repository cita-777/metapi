// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ToastProvider } from '../components/Toast.js';
import ProxyLogs from './ProxyLogs.js';

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    getProxyLogsQuery: vi.fn(),
    getProxyLogsMeta: vi.fn(),
    getProxyLogDetail: vi.fn(),
    getProxyDebugTraces: vi.fn(),
    getProxyDebugTraceDetail: vi.fn(),
    getRuntimeSettings: vi.fn(),
    updateRuntimeSettings: vi.fn(),
  },
}));

vi.mock('../api.js', () => ({
  api: apiMock,
}));

const noChannelLog = {
  id: 5031,
  createdAt: '2026-12-25 03:00:00',
  routeId: null,
  channelId: null,
  accountId: null,
  downstreamApiKeyId: 9,
  modelRequested: 'missing-model-503',
  modelActual: null,
  status: 'failed',
  httpStatus: 503,
  isStream: false,
  firstByteLatencyMs: null,
  latencyMs: 6,
  promptTokens: 0,
  completionTokens: 0,
  totalTokens: 0,
  retryCount: 0,
  estimatedCost: 0,
  errorMessage: '[downstream:/v1/chat/completions] No available channels for this model',
  username: null,
  siteId: null,
  siteName: null,
  siteUrl: null,
  clientFamily: 'codex',
  clientAppId: 'codex-cli',
  clientAppName: 'Codex CLI',
  clientConfidence: 'exact',
  downstreamKeyName: '无通道测试Key',
  downstreamKeyGroupName: null,
  downstreamKeyTags: [],
};

describe('1.x ProxyLogs 无账号和站点失败记录展示', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    apiMock.getProxyLogsQuery.mockResolvedValue({
      items: [noChannelLog],
      total: 1,
      page: 1,
      pageSize: 50,
    });
    apiMock.getProxyLogsMeta.mockResolvedValue({
      clientOptions: [{ value: 'app:codex-cli', label: '应用 · Codex CLI' }],
      summary: { totalCount: 1, successCount: 0, failedCount: 1, totalCost: 0, totalTokensAll: 0 },
      sites: [],
    });
    apiMock.getProxyLogDetail.mockResolvedValue({
      ...noChannelLog,
      billingDetails: null,
    });
    apiMock.getRuntimeSettings.mockResolvedValue({ proxyDebugTraceEnabled: false });
    apiMock.getProxyDebugTraces.mockResolvedValue({ items: [] });
  });

  afterEach(cleanup);

  it('正常展示没有账号和站点的无通道失败记录并在展开详情后显示错误原因', async () => {
    render(
      <MemoryRouter>
        <ToastProvider>
          <ProxyLogs />
        </ToastProvider>
      </MemoryRouter>,
    );

    const modelCell = await screen.findByText('missing-model-503');
    const row = modelCell.closest('tr');
    expect(row).toBeTruthy();
    expect(within(row!).getByText('失败')).toBeTruthy();
    expect(within(row!).getByText('Codex CLI')).toBeTruthy();
    expect(within(row!).getByText('$0.000000')).toBeTruthy();
    expect(within(row!).getByText('-')).toBeTruthy();

    fireEvent.click(modelCell);

    await waitFor(() => {
      expect(apiMock.getProxyLogDetail).toHaveBeenCalledWith(5031);
      expect(screen.getByText('No available channels for this model')).toBeTruthy();
    });
    expect(screen.getByText('未知站点')).toBeTruthy();
    expect(screen.getByText('未知账号')).toBeTruthy();
    expect(screen.getByText('/v1/chat/completions')).toBeTruthy();
  });
});
