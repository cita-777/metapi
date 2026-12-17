import { beforeEach, describe, expect, it, vi } from 'vitest';

const {
  hasProxyLogBillingDetailsColumnMock,
  hasProxyLogCacheTokensColumnsMock,
  hasProxyLogClientColumnsMock,
  hasProxyLogDownstreamApiKeyIdColumnMock,
  hasProxyLogStreamTimingColumnsMock,
  hasProxyLogRequestTraceIdColumnMock,
  hasProxyLogTokenIdColumnMock,
  hasProxyLogReasoningEffortColumnMock,
  hasProxyLogResponseModelColumnMock,
  dbInsertMock,
  dbInsertValuesMock,
  dbInsertRunMock,
  proxyLogsSchema,
} = vi.hoisted(() => ({
  hasProxyLogBillingDetailsColumnMock: vi.fn(),
  hasProxyLogCacheTokensColumnsMock: vi.fn(),
  hasProxyLogClientColumnsMock: vi.fn(),
  hasProxyLogDownstreamApiKeyIdColumnMock: vi.fn(),
  hasProxyLogStreamTimingColumnsMock: vi.fn(),
  hasProxyLogRequestTraceIdColumnMock: vi.fn(),
  hasProxyLogTokenIdColumnMock: vi.fn(),
  hasProxyLogReasoningEffortColumnMock: vi.fn(),
  hasProxyLogResponseModelColumnMock: vi.fn(),
  dbInsertMock: vi.fn(),
  dbInsertValuesMock: vi.fn(),
  dbInsertRunMock: vi.fn(),
  proxyLogsSchema: {
    id: 'id',
    routeId: 'route_id',
    channelId: 'channel_id',
    accountId: 'account_id',
    modelRequested: 'model_requested',
    modelActual: 'model_actual',
    status: 'status',
    httpStatus: 'http_status',
    isStream: 'is_stream',
    firstByteLatencyMs: 'first_byte_latency_ms',
    latencyMs: 'latency_ms',
    promptTokens: 'prompt_tokens',
    completionTokens: 'completion_tokens',
    totalTokens: 'total_tokens',
    cacheReadTokens: 'cache_read_tokens',
    cacheCreationTokens: 'cache_creation_tokens',
    reasoningEffort: 'reasoning_effort',
    responseModel: 'response_model',
    estimatedCost: 'estimated_cost',
    billingDetails: 'billing_details',
    clientFamily: 'client_family',
    clientAppId: 'client_app_id',
    clientAppName: 'client_app_name',
    clientConfidence: 'client_confidence',
    errorMessage: 'error_message',
    requestTraceId: 'request_trace_id',
    tokenId: 'token_id',
    retryCount: 'retry_count',
    createdAt: 'created_at',
  },
}));

vi.mock('../db/index.js', () => ({
  db: {
    insert: (...args: unknown[]) => dbInsertMock(...args),
  },
  schema: {
    proxyLogs: proxyLogsSchema,
  },
  hasProxyLogBillingDetailsColumn: (...args: unknown[]) => hasProxyLogBillingDetailsColumnMock(...args),
  hasProxyLogCacheTokensColumns: (...args: unknown[]) => hasProxyLogCacheTokensColumnsMock(...args),
  hasProxyLogClientColumns: (...args: unknown[]) => hasProxyLogClientColumnsMock(...args),
  hasProxyLogDownstreamApiKeyIdColumn: (...args: unknown[]) => hasProxyLogDownstreamApiKeyIdColumnMock(...args),
  hasProxyLogStreamTimingColumns: (...args: unknown[]) => hasProxyLogStreamTimingColumnsMock(...args),
  hasProxyLogRequestTraceIdColumn: (...args: unknown[]) => hasProxyLogRequestTraceIdColumnMock(...args),
  hasProxyLogTokenIdColumn: (...args: unknown[]) => hasProxyLogTokenIdColumnMock(...args),
  hasProxyLogReasoningEffortColumn: (...args: unknown[]) => hasProxyLogReasoningEffortColumnMock(...args),
  hasProxyLogResponseModelColumn: (...args: unknown[]) => hasProxyLogResponseModelColumnMock(...args),
}));

import { insertProxyLog, parseProxyLogBillingDetails, withProxyLogSelectFields } from './proxyLogStore.js';
import { setCurrentReasoningEffort } from './reasoningEffort.js';
import { captureUpstreamResponseModel, setUpstreamResponseModel } from './upstreamResponseModel.js';

describe('proxyLogStore', () => {
  beforeEach(() => {
    hasProxyLogBillingDetailsColumnMock.mockReset();
    hasProxyLogCacheTokensColumnsMock.mockReset();
    hasProxyLogClientColumnsMock.mockReset();
    hasProxyLogDownstreamApiKeyIdColumnMock.mockReset();
    hasProxyLogStreamTimingColumnsMock.mockReset();
    hasProxyLogRequestTraceIdColumnMock.mockReset();
    hasProxyLogTokenIdColumnMock.mockReset();
    hasProxyLogReasoningEffortColumnMock.mockReset();
    hasProxyLogResponseModelColumnMock.mockReset();
    dbInsertMock.mockReset();
    dbInsertValuesMock.mockReset();
    dbInsertRunMock.mockReset();
    hasProxyLogBillingDetailsColumnMock.mockResolvedValue(false);
    hasProxyLogCacheTokensColumnsMock.mockResolvedValue(false);
    hasProxyLogClientColumnsMock.mockResolvedValue(false);
    hasProxyLogDownstreamApiKeyIdColumnMock.mockResolvedValue(false);
    hasProxyLogStreamTimingColumnsMock.mockResolvedValue(false);
    hasProxyLogRequestTraceIdColumnMock.mockResolvedValue(false);
    hasProxyLogTokenIdColumnMock.mockResolvedValue(false);
    hasProxyLogReasoningEffortColumnMock.mockResolvedValue(false);
    hasProxyLogResponseModelColumnMock.mockResolvedValue(false);
    // The capture lives in module-level async storage; a test that set it must
    // not leak into the next one.
    setUpstreamResponseModel(null);

    dbInsertMock.mockReturnValue({
      values: (...args: unknown[]) => dbInsertValuesMock(...args),
    });
    dbInsertValuesMock.mockReturnValue({
      run: (...args: unknown[]) => dbInsertRunMock(...args),
    });
  });

  it('scrubs secrets out of the kept error text, whatever the masking settings say', async () => {
    await insertProxyLog({
      modelRequested: 'gpt-4o-mini',
      status: 'failed',
      errorMessage: 'upstream said: {"error":{"api_key":"sk-proj-abcdEFGH1234ijklMNOP5678qrst"}}',
    } as unknown as Parameters<typeof insertProxyLog>[0]);

    const values = dbInsertValuesMock.mock.calls[0][0] as Record<string, unknown>;
    expect(String(values.errorMessage)).not.toContain('sk-proj-abcdEFGH1234ijklMNOP5678qrst');
    expect(String(values.errorMessage)).toContain('[REDACTED');
  });

  it('persists cache tokens lifted from billing details', async () => {
    hasProxyLogCacheTokensColumnsMock.mockResolvedValue(true);
    hasProxyLogBillingDetailsColumnMock.mockResolvedValue(true);

    await insertProxyLog({
      modelRequested: 'claude-sonnet-4-5',
      status: 'success',
      promptTokens: 3,
      completionTokens: 230,
      billingDetails: { usage: { cacheReadTokens: 50483, cacheCreationTokens: 181 } },
    } as unknown as Parameters<typeof insertProxyLog>[0]);

    const values = dbInsertValuesMock.mock.calls[0][0] as Record<string, unknown>;
    expect(values.cacheReadTokens).toBe(50483);
    expect(values.cacheCreationTokens).toBe(181);
  });

  it('persists the reasoning effort captured for the request', async () => {
    hasProxyLogReasoningEffortColumnMock.mockResolvedValue(true);
    setCurrentReasoningEffort('high');
    try {
      await insertProxyLog({
        modelRequested: 'gpt-5',
        status: 'success',
      } as unknown as Parameters<typeof insertProxyLog>[0]);

      const values = dbInsertValuesMock.mock.calls[0][0] as Record<string, unknown>;
      expect(values.reasoningEffort).toBe('high');
    } finally {
      setCurrentReasoningEffort(null);
    }
  });

  it('leaves the reasoning effort null when the client asked for none', async () => {
    setCurrentReasoningEffort(null);

    await insertProxyLog({
      modelRequested: 'gpt-5',
      status: 'success',
    } as unknown as Parameters<typeof insertProxyLog>[0]);

    const values = dbInsertValuesMock.mock.calls[0][0] as Record<string, unknown>;
    expect(values).not.toHaveProperty('reasoningEffort');
  });

  it('persists the response model the upstream reported', async () => {
    hasProxyLogResponseModelColumnMock.mockResolvedValue(true);
    captureUpstreamResponseModel({ model: 'deepseek-v4.1-flash-1017' });

    await insertProxyLog({
      modelRequested: 'deepseek-v4.1-flash',
      modelActual: 'deepseek-v4.1-flash',
      status: 'success',
    } as unknown as Parameters<typeof insertProxyLog>[0]);

    const values = dbInsertValuesMock.mock.calls[0][0] as Record<string, unknown>;
    expect(values.responseModel).toBe('deepseek-v4.1-flash-1017');
  });

  it('omits the response model when the column is missing', async () => {
    hasProxyLogResponseModelColumnMock.mockResolvedValue(false);
    captureUpstreamResponseModel({ model: 'deepseek-v4.1-flash-1017' });

    await insertProxyLog({
      modelRequested: 'deepseek-v4.1-flash',
      status: 'success',
    } as unknown as Parameters<typeof insertProxyLog>[0]);

    const values = dbInsertValuesMock.mock.calls[0][0] as Record<string, unknown>;
    expect(values).not.toHaveProperty('responseModel');
  });

  it('persists the token snapshot when the column exists', async () => {
    hasProxyLogTokenIdColumnMock.mockResolvedValue(true);

    await insertProxyLog({
      modelRequested: 'step-5-preview:free',
      status: 'success',
      channelId: 4,
      tokenId: 91,
    } as unknown as Parameters<typeof insertProxyLog>[0]);

    const values = dbInsertValuesMock.mock.calls[0][0] as Record<string, unknown>;
    expect(values.tokenId).toBe(91);
  });

  it('omits the token snapshot when the column is missing', async () => {
    hasProxyLogTokenIdColumnMock.mockResolvedValue(false);

    await insertProxyLog({
      modelRequested: 'step-5-preview:free',
      status: 'success',
      tokenId: 91,
    } as unknown as Parameters<typeof insertProxyLog>[0]);

    const values = dbInsertValuesMock.mock.calls[0][0] as Record<string, unknown>;
    expect(values).not.toHaveProperty('tokenId');
  });

  it('omits the token snapshot when no token was resolved', async () => {
    hasProxyLogTokenIdColumnMock.mockResolvedValue(true);

    await insertProxyLog({
      modelRequested: 'step-5-preview',
      status: 'success',
      tokenId: null,
    } as unknown as Parameters<typeof insertProxyLog>[0]);

    const values = dbInsertValuesMock.mock.calls[0][0] as Record<string, unknown>;
    expect(values).not.toHaveProperty('tokenId');
  });

  it('prefers explicit cache tokens over the billing details copy', async () => {
    hasProxyLogCacheTokensColumnsMock.mockResolvedValue(true);

    await insertProxyLog({
      modelRequested: 'claude-sonnet-4-5',
      status: 'success',
      cacheReadTokens: 100,
      cacheCreationTokens: 5,
      billingDetails: { usage: { cacheReadTokens: 50483, cacheCreationTokens: 181 } },
    } as unknown as Parameters<typeof insertProxyLog>[0]);

    const values = dbInsertValuesMock.mock.calls[0][0] as Record<string, unknown>;
    expect(values.cacheReadTokens).toBe(100);
    expect(values.cacheCreationTokens).toBe(5);
  });

  it('exposes the cache token columns in select fields', async () => {
    hasProxyLogCacheTokensColumnsMock.mockResolvedValue(true);
    const runner = vi.fn().mockResolvedValue([]);

    await withProxyLogSelectFields(runner);

    expect(runner.mock.calls[0][0].includeCacheTokens).toBe(true);
    expect(runner.mock.calls[0][0].fields.cacheReadTokens).toBe('cache_read_tokens');
    expect(runner.mock.calls[0][0].fields.cacheCreationTokens).toBe('cache_creation_tokens');
  });

  it('retries proxy log selects without billing details when the column is missing', async () => {
    hasProxyLogBillingDetailsColumnMock.mockResolvedValue(true);
    const runner = vi.fn()
      .mockRejectedValueOnce(new Error('column proxy_logs.billing_details does not exist'))
      .mockResolvedValueOnce([{ id: 1 }]);

    await expect(withProxyLogSelectFields(runner, { includeBillingDetails: true })).resolves.toEqual([{ id: 1 }]);

    expect(runner).toHaveBeenCalledTimes(2);
    expect(runner.mock.calls[0][0].includeBillingDetails).toBe(true);
    expect(runner.mock.calls[0][0].fields.billingDetails).toBe('billing_details');
    expect(runner.mock.calls[1][0].includeBillingDetails).toBe(false);
    expect(runner.mock.calls[1][0].fields.billingDetails).toBeUndefined();
  });

  it('retries proxy log selects without stream timing fields when the columns are missing', async () => {
    hasProxyLogStreamTimingColumnsMock.mockResolvedValue(true);
    const runner = vi.fn()
      .mockRejectedValueOnce(new Error('column proxy_logs.first_byte_latency_ms does not exist'))
      .mockResolvedValueOnce([{ id: 1 }]);

    await expect(withProxyLogSelectFields(runner)).resolves.toEqual([{ id: 1 }]);

    expect(runner).toHaveBeenCalledTimes(2);
    expect(runner.mock.calls[0][0].includeStreamTimingFields).toBe(true);
    expect(runner.mock.calls[0][0].fields.isStream).toBe('is_stream');
    expect(runner.mock.calls[0][0].fields.firstByteLatencyMs).toBe('first_byte_latency_ms');
    expect(runner.mock.calls[1][0].includeStreamTimingFields).toBe(false);
    expect(runner.mock.calls[1][0].fields.isStream).toBeUndefined();
    expect(runner.mock.calls[1][0].fields.firstByteLatencyMs).toBeUndefined();
  });

  it('accepts parsed billing details objects for helper-level callers', () => {
    expect(parseProxyLogBillingDetails({
      source: 'pricing',
      usd: 1.25,
    })).toEqual({
      source: 'pricing',
      usd: 1.25,
    });
  });

  it('canonicalizes the downstream model name (drops provider prefix) before insert', async () => {
    hasProxyLogBillingDetailsColumnMock.mockResolvedValue(true);
    dbInsertRunMock.mockResolvedValue(undefined);

    await insertProxyLog({
      modelRequested: 'mimo/mimo-v2.5',
      modelActual: 'mimo/mimo-v2.5',
    });

    expect(dbInsertValuesMock).toHaveBeenCalledTimes(1);
    expect(dbInsertValuesMock.mock.calls[0][0]).toMatchObject({
      // requested collapses to the canonical key…
      modelRequested: 'mimo-v2.5',
      // …but actual keeps the raw upstream name used for forwarding.
      modelActual: 'mimo/mimo-v2.5',
    });
  });

  it('retries proxy log inserts without billing details when the column is missing', async () => {
    hasProxyLogBillingDetailsColumnMock.mockResolvedValue(true);
    dbInsertRunMock
      .mockRejectedValueOnce(new Error('column proxy_logs.billing_details does not exist'))
      .mockResolvedValueOnce(undefined);

    await insertProxyLog({
      modelRequested: 'gpt-5',
      billingDetails: { total: 1 },
    });

    expect(dbInsertValuesMock).toHaveBeenCalledTimes(2);
    expect(dbInsertValuesMock.mock.calls[0][0]).toMatchObject({
      modelRequested: 'gpt-5',
      billingDetails: JSON.stringify({ total: 1 }),
    });
    expect(dbInsertValuesMock.mock.calls[1][0]).toMatchObject({
      modelRequested: 'gpt-5',
    });
    expect(dbInsertValuesMock.mock.calls[1][0].billingDetails).toBeUndefined();
  });

  it('falls back to base values when both billing details and downstream key columns are missing', async () => {
    hasProxyLogBillingDetailsColumnMock.mockResolvedValue(true);
    hasProxyLogDownstreamApiKeyIdColumnMock.mockResolvedValue(true);
    dbInsertRunMock
      .mockRejectedValueOnce(new Error('column proxy_logs.billing_details does not exist'))
      .mockRejectedValueOnce(new Error('column proxy_logs.downstream_api_key_id does not exist'))
      .mockResolvedValueOnce(undefined);

    await insertProxyLog({
      modelRequested: 'gpt-5',
      billingDetails: { total: 1 },
      downstreamApiKeyId: 12,
    });

    expect(dbInsertValuesMock).toHaveBeenCalledTimes(3);
    expect(dbInsertValuesMock.mock.calls[0][0]).toMatchObject({
      modelRequested: 'gpt-5',
      billingDetails: JSON.stringify({ total: 1 }),
      downstreamApiKeyId: 12,
    });
    expect(dbInsertValuesMock.mock.calls[1][0]).toMatchObject({
      modelRequested: 'gpt-5',
      downstreamApiKeyId: 12,
    });
    expect(dbInsertValuesMock.mock.calls[2][0]).toMatchObject({
      modelRequested: 'gpt-5',
    });
    expect(dbInsertValuesMock.mock.calls[2][0].billingDetails).toBeUndefined();
    expect(dbInsertValuesMock.mock.calls[2][0].downstreamApiKeyId).toBeUndefined();
  });

  it('writes structured client fields when the schema supports them', async () => {
    hasProxyLogClientColumnsMock.mockResolvedValue(true);

    await insertProxyLog({
      modelRequested: 'gpt-5',
      clientFamily: 'codex',
      clientAppId: 'cherry_studio',
      clientAppName: 'Cherry Studio',
      clientConfidence: 'exact',
    });

    expect(dbInsertValuesMock).toHaveBeenCalledTimes(1);
    expect(dbInsertValuesMock.mock.calls[0][0]).toMatchObject({
      modelRequested: 'gpt-5',
      clientFamily: 'codex',
      clientAppId: 'cherry_studio',
      clientAppName: 'Cherry Studio',
      clientConfidence: 'exact',
    });
  });

  it('preserves null token fields instead of coercing unknown usage to zero', async () => {
    await insertProxyLog({
      modelRequested: 'gpt-5',
      promptTokens: null,
      completionTokens: null,
      totalTokens: null,
    });

    expect(dbInsertValuesMock).toHaveBeenCalledTimes(1);
    expect(dbInsertValuesMock.mock.calls[0][0]).toMatchObject({
      modelRequested: 'gpt-5',
      promptTokens: null,
      completionTokens: null,
      totalTokens: null,
    });
  });

  it('retries proxy log inserts without structured client fields when those columns are missing', async () => {
    hasProxyLogClientColumnsMock.mockResolvedValue(true);
    dbInsertRunMock
      .mockRejectedValueOnce(new Error('column proxy_logs.client_app_id does not exist'))
      .mockResolvedValueOnce(undefined);

    await insertProxyLog({
      modelRequested: 'gpt-5',
      clientFamily: 'codex',
      clientAppId: 'cherry_studio',
      clientAppName: 'Cherry Studio',
      clientConfidence: 'exact',
    });

    expect(dbInsertValuesMock).toHaveBeenCalledTimes(2);
    expect(dbInsertValuesMock.mock.calls[0][0]).toMatchObject({
      modelRequested: 'gpt-5',
      clientFamily: 'codex',
      clientAppId: 'cherry_studio',
      clientAppName: 'Cherry Studio',
      clientConfidence: 'exact',
    });
    expect(dbInsertValuesMock.mock.calls[1][0]).toMatchObject({
      modelRequested: 'gpt-5',
    });
    expect(dbInsertValuesMock.mock.calls[1][0].clientFamily).toBeUndefined();
    expect(dbInsertValuesMock.mock.calls[1][0].clientAppId).toBeUndefined();
    expect(dbInsertValuesMock.mock.calls[1][0].clientAppName).toBeUndefined();
    expect(dbInsertValuesMock.mock.calls[1][0].clientConfidence).toBeUndefined();
  });

  it('retries proxy log inserts without stream timing fields when those columns are missing', async () => {
    hasProxyLogStreamTimingColumnsMock.mockResolvedValue(true);
    dbInsertRunMock
      .mockRejectedValueOnce(new Error('column proxy_logs.is_stream does not exist'))
      .mockResolvedValueOnce(undefined);

    await insertProxyLog({
      modelRequested: 'gpt-5',
      isStream: true,
      firstByteLatencyMs: 42,
    });

    expect(dbInsertValuesMock).toHaveBeenCalledTimes(2);
    expect(dbInsertValuesMock.mock.calls[0][0]).toMatchObject({
      modelRequested: 'gpt-5',
      isStream: true,
      firstByteLatencyMs: 42,
    });
    expect(dbInsertValuesMock.mock.calls[1][0]).toMatchObject({
      modelRequested: 'gpt-5',
    });
    expect(dbInsertValuesMock.mock.calls[1][0].isStream).toBeUndefined();
    expect(dbInsertValuesMock.mock.calls[1][0].firstByteLatencyMs).toBeUndefined();
  });
});
