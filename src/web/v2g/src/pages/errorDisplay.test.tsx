// @vitest-environment jsdom
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { ApiError, type InsightLog } from '../../../api';
import { NETWORK_ERROR_MESSAGE } from '../../../domain/errorMessage';
import { Button } from '@/components/ui/button';
import { toast } from '@/components/ui/toast';
import { settings } from '@/demo/fixtures/settings';
import { renderPage, reply, server, setupPageTests } from '@/testing/page';
import AboutPage from './AboutPage';
import LogsPage from './LogsPage';

setupPageTests();

function failedLog(overrides: Partial<InsightLog> = {}): InsightLog {
  return {
    id: 42,
    createdAt: '2026-01-02T03:04:05.000Z',
    routeId: 1,
    channelId: 1,
    accountId: 1,
    downstreamApiKeyId: 1,
    modelRequested: 'gpt-test',
    modelActual: 'gpt-test',
    status: 'failed',
    httpStatus: 429,
    latencyMs: 1200,
    firstByteLatencyMs: 300,
    isStream: true,
    promptTokens: 100,
    completionTokens: 20,
    totalTokens: 120,
    estimatedCost: 0.5,
    retryCount: 0,
    accessType: 'account',
    terminationReason: 'completed',
    siteId: 1,
    siteName: '甲站',
    platform: 'new-api',
    username: 'user-1',
    errorMessage: '[upstream:/v1/chat] quota exceeded',
    usageSource: 'upstream',
    clientFamily: 'codex',
    ...overrides,
  };
}

describe('界面错误提示中文化与英文回退', () => {
  it('断网时在中文界面显示中文提示且不出现 Failed to fetch', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new TypeError('Failed to fetch')));
    renderPage(<AboutPage />);
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain(NETWORK_ERROR_MESSAGE);
    expect(alert.textContent).not.toContain('Failed to fetch');
  });

  it('断网时在英文界面显示英文提示且不出现汉字', async () => {
    localStorage.setItem('app_language', 'en');
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new TypeError('Failed to fetch')));
    renderPage(<AboutPage />);
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain(
      'Could not connect to Metapi. Check your network or make sure the service is running',
    );
    expect(alert.textContent).not.toMatch(/[\u3400-\u9fff]/);
  });

  it('不认识的英文错误在中文界面提供可展开的原文，且原文带 translate="no"；英文界面直接显示原文', async () => {
    const raw = 'upstream edge proxy rejected handshake';
    server.on({
      'GET /api/update-center/status': reply(502, { message: raw }),
    });

    const zhView = renderPage(<AboutPage />);
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('站点返回了无法识别的错误（HTTP 502）');
    expect(alert.textContent).not.toContain(raw);
    const expandButton = within(alert).getByRole('button', { name: '查看原文' });
    fireEvent.click(expandButton);
    const rawNode = within(alert).getByText(raw);
    expect(rawNode.getAttribute('translate')).toBe('no');
    fireEvent.click(within(alert).getByRole('button', { name: '收起原文' }));
    expect(within(alert).queryByText(raw)).toBeNull();
    zhView.unmount();

    localStorage.setItem('app_language', 'en');
    renderPage(<AboutPage />);
    const enAlert = await screen.findByRole('alert');
    expect(enAlert.textContent).toContain(raw);
    expect(within(enAlert).queryByRole('button', { name: '查看原文' })).toBeNull();
  });

  it('浮动提示先只显示中文原因，点开后可以看到原文', async () => {
    const raw = 'upstream edge proxy rejected handshake';
    renderPage(
      <Button
        onClick={() => toast.error(new ApiError(502, raw))}
      >
        触发提示
      </Button>,
    );
    fireEvent.click(screen.getByRole('button', { name: '触发提示' }));
    expect(await screen.findByText('站点返回了无法识别的错误（HTTP 502）')).toBeTruthy();
    expect(screen.queryByText(raw)).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: '查看原文' }));
    expect(screen.getByText(raw)).toBeTruthy();
  });

  it('主动取消进行中的请求不会展示报错提示', async () => {
    let abortSignal: AbortSignal | undefined;
    vi.stubGlobal(
      'fetch',
      vi.fn((_input: RequestInfo | URL, init?: RequestInit) => {
        abortSignal = init?.signal ?? undefined;
        return new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener(
            'abort',
            () => reject(new DOMException('请求已取消', 'AbortError')),
            { once: true },
          );
        });
      }),
    );
    const view = renderPage(<AboutPage />);
    await waitFor(() => expect(abortSignal).toBeDefined());
    view.unmount();
    expect(abortSignal?.aborted).toBe(true);
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('使用日志详情中文化错误提示，同时在原始记录里保留原始错误信息', async () => {
    const item = failedLog();
    server.on({
      'GET /api/stats/proxy-logs': ({ query }: { query: URLSearchParams }) =>
        query.get('view') === 'meta'
          ? { clientOptions: [], sites: [] }
          : {
              items: [item],
              total: 1,
              generatedAt: '2026-01-02T03:04:05.000Z',
              export: { limit: 50, returned: 1, complete: true },
              summary: {
                totalCount: 1,
                successCount: 0,
                failedCount: 1,
                retriedCount: 0,
                clientAbortCount: 0,
                totalTokens: 120,
                tokenSamples: 1,
                estimatedCost: 0.5,
                costSamples: 1,
                averageLatencyMs: 1200,
                latencySamples: 1,
                unknownAccessCount: 0,
              },
            },
      'GET /api/accounts': { generatedAt: '2026-01-01T00:00:00Z', accounts: [] },
      'GET /api/sites': [],
      'GET /api/downstream-keys': { success: true, items: [] },
      'GET /api/settings/runtime': settings,
      'GET /api/stats/proxy-debug/traces': { items: [], total: 0 },
      'GET /api/stats/proxy-logs/:id': item,
    });
    renderPage(<LogsPage />, { path: '/logs?detail=42' });
    const drawer = await screen.findByRole('dialog', { name: 'gpt-test' });
    expect(within(drawer).getByText('账户余额或额度不足，请检查站点余额')).toBeTruthy();
    fireEvent.click(within(drawer).getByRole('button', { name: '原始记录' }));
    expect(await within(drawer).findByText(/quota exceeded/)).toBeTruthy();
  });
});
