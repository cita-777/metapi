import { afterEach, describe, expect, it, vi } from 'vitest';
import { channelProtocolSupport, readChannelProtocolEvidence } from './channelProtocolSupport.js';
import {
  applyUpstreamEndpointRuntimePreference,
  buildEndpointCapabilityProfile,
  getUpstreamEndpointRuntimeStateSnapshot,
  recordUpstreamEndpointFailure,
  recordUpstreamEndpointSuccess,
  resetUpstreamEndpointRuntimeState,
} from './upstreamEndpointRuntimeMemory.js';

const messages = {
  siteId: 11, accountId: 12, identityRevision: 1, modelName: 'model',
  endpoint: 'messages', requestPath: '/v1/messages', downstreamFormat: 'claude',
} as const;

describe('channel protocol support', () => {
  afterEach(() => {
    resetUpstreamEndpointRuntimeState();
    vi.useRealTimers();
  });

  it('distinguishes provider constraints, explicit endpoints and generic preference hints', () => {
    const support = (platform: string, supportedEndpointTypes: string[] = []) => channelProtocolSupport(
      { platform, supportedEndpointTypes }, 'responses',
    );
    expect(support('codex')).toBe('supported');
    expect(support('claude')).toBe('unsupported');
    expect(support('new-api')).toBe('unknown');
    expect(support('new-api', ['openai'])).toBe('unknown');
    expect(support('new-api', ['/v1/responses'])).toBe('supported');
    expect(support('new-api', ['messages'])).toBe('unsupported');
    expect(channelProtocolSupport({ platform: 'antigravity' }, 'gemini')).toBe('supported');
    expect(channelProtocolSupport({ platform: 'gemini' }, 'chat')).toBe('supported');
  });

  function firstEndpoint(siteId: number, nowMs?: number) {
    return applyUpstreamEndpointRuntimePreference(['chat', 'messages'], {
      ...messages, siteId, capabilityProfile: buildEndpointCapabilityProfile(messages),
    }, nowMs)[0];
  }

  it('容量满时淘汰最久未使用的偏好，访问时间相同则先淘汰最早插入的项', () => {
    vi.useFakeTimers();
    const remember = (siteId: number) => recordUpstreamEndpointSuccess({ ...messages, siteId });
    for (let siteId = 1; siteId <= 512; siteId++) remember(siteId);
    expect(firstEndpoint(1)).toBe('messages');
    remember(513);
    expect(firstEndpoint(1)).toBe('chat');

    vi.advanceTimersByTime(1);
    expect(firstEndpoint(2)).toBe('messages');
    remember(514);
    expect(firstEndpoint(2)).toBe('messages');
    expect(firstEndpoint(3)).toBe('chat');
  });

  it('回拨时钟后按最近一次选路时间清理，已清理的偏好不会恢复', () => {
    vi.useFakeTimers();
    const start = Date.now();
    const hour = 3600_000;
    const other = { ...messages, siteId: 22 };
    recordUpstreamEndpointSuccess(messages);
    expect(firstEndpoint(messages.siteId, start + 2 * hour)).toBe('messages');
    vi.setSystemTime(start + 24 * hour);
    recordUpstreamEndpointSuccess(other);

    expect(firstEndpoint(messages.siteId, start + hour)).toBe('messages');
    vi.setSystemTime(start + 25 * hour);
    recordUpstreamEndpointSuccess(other);
    expect(firstEndpoint(messages.siteId, start + hour)).toBe('chat');
  });

  it('shares actual Messages results across clients without sharing routing preferences', () => {
    vi.useFakeTimers();
    const chat = { ...messages, downstreamFormat: 'openai' as const };
    recordUpstreamEndpointSuccess(chat);
    expect(readChannelProtocolEvidence(messages, 'messages')).toBe('supported');
    expect(readChannelProtocolEvidence(messages, 'chat')).toBe('unknown');
    expect(getUpstreamEndpointRuntimeStateSnapshot(chat).preferredEndpoint).toBe('messages');
    expect(getUpstreamEndpointRuntimeStateSnapshot(messages).preferredEndpoint).toBeNull();
    recordUpstreamEndpointFailure({ ...chat, status: 404, errorText: '404 page not found' });
    expect(readChannelProtocolEvidence(messages, 'messages')).toBe('unsupported');
    expect(getUpstreamEndpointRuntimeStateSnapshot(messages).blockedEndpoints).toEqual([]);
    vi.advanceTimersByTime(6 * 3600_000);
    expect(readChannelProtocolEvidence(messages, 'messages')).toBe('unknown');
  });

  it.each([
    [400, '{"error":{"type":"invalid_request_error","message":"Invalid schema for tools[0]"}}'],
    [400, 'Unsupported parameter: temperature'],
    [400, '{"error":{"type":"invalid_request_error","message":"Missing input to use /v1/responses"}}'],
    [400, '{"error":{"type":"invalid_request_error","message":"Invalid tool schema","param":"unsupported endpoint"}}'],
    [400, 'input is required'],
    [400, 'Unsupported media type: application/json'],
    [404, undefined],
    [404, '{"error":{"code":"model_not_found","message":"Model not found"}}'],
    [404, '模型不存在'],
    [404, 'file not found'],
    [404, 'Not Found'],
    [415, 'Unsupported Media Type'],
    [415, 'Only application/json is allowed'],
    [415, undefined],
  ] as const)('HTTP %i 不明确指向端点时保留已有证据与选路屏蔽规则（%s）', (status, errorText) => {
    vi.useFakeTimers();
    recordUpstreamEndpointSuccess(messages);
    const write = recordUpstreamEndpointFailure({ ...messages, status, errorText });
    expect(write).toMatchObject({ action: 'failure', blockedEndpoint: 'messages' });
    expect(getUpstreamEndpointRuntimeStateSnapshot(messages).blockedEndpoints).toEqual(['messages']);
    expect(readChannelProtocolEvidence(messages, 'messages')).toBe('supported');
    vi.advanceTimersByTime(6 * 3600_000);
    expect(getUpstreamEndpointRuntimeStateSnapshot(messages).blockedEndpoints).toEqual([]);
    expect(readChannelProtocolEvidence(messages, 'messages')).toBe('supported');
  });

  it.each([
    [400, '{"error":{"type":"invalid_request_error","message":"Unsupported endpoint /v1/messages"}}'],
    [400, '/v1/messages is not supported'],
    [400, 'Please use the Responses API instead.'],
    [403, 'This group does not allow /v1/messages dispatch'],
    [404, '{"error":{"code":"endpoint_not_found"}}'],
    [404, 'Cannot POST /v1/messages'],
    [404, 'Route /v1/messages not found'],
    [405, 'Method Not Allowed'],
    [415, 'Unknown endpoint /v1/messages'],
    [501, 'Not Implemented'],
  ] as const)('HTTP %i 明确拒绝端点时记录不支持（%s）', (status, errorText) => {
    recordUpstreamEndpointFailure({ ...messages, status, errorText });
    expect(readChannelProtocolEvidence(messages, 'messages')).toBe('unsupported');
  });

  it('明确要求换端点时只记录本端点不支持，保持原来的选路结果', () => {
    const write = recordUpstreamEndpointFailure({ ...messages, status: 400, errorText: 'Please use /v1/responses instead' });
    expect(write).toBeNull();
    expect(readChannelProtocolEvidence(messages, 'messages')).toBe('unsupported');
    expect(readChannelProtocolEvidence(messages, 'responses')).toBe('unknown');
  });

  it('keeps evidence for a successful Responses fallback even when it cannot become preferred', () => {
    const responses = { ...messages, downstreamFormat: 'responses' as const };
    expect(recordUpstreamEndpointSuccess(responses)).toBeNull();
    expect(getUpstreamEndpointRuntimeStateSnapshot(responses).preferredEndpoint).toBeNull();
    expect(readChannelProtocolEvidence(messages, 'messages')).toBe('supported');
    expect(readChannelProtocolEvidence(messages, 'responses')).toBe('unknown');
  });

  it('isolates evidence from a previous identity, including late results', () => {
    const current = { ...messages, identityRevision: 2 };
    recordUpstreamEndpointSuccess(messages);
    expect(readChannelProtocolEvidence(current, 'messages')).toBe('unknown');
    recordUpstreamEndpointFailure({ ...current, status: 405 });
    recordUpstreamEndpointSuccess(messages);
    expect(readChannelProtocolEvidence(current, 'messages')).toBe('unsupported');
  });

  it('does not treat a suggested fallback as proof or reuse evidence from a different account', () => {
    vi.useFakeTimers();
    const context = { siteId: 11, accountId: 12, identityRevision: 1, modelName: 'model', downstreamFormat: 'openai' as const };
    const read = (accountId = 12) => channelProtocolSupport({
      platform: 'new-api', runtime: readChannelProtocolEvidence({ ...context, accountId }, 'chat'),
    }, 'chat');
    const suggested = recordUpstreamEndpointFailure({
      ...context, endpoint: 'messages', status: 404, errorText: 'Use /v1/chat/completions instead',
    });
    expect(suggested?.preferredEndpoint).toBe('chat');
    expect(read()).toBe('unknown');
    recordUpstreamEndpointSuccess({ ...context, endpoint: 'chat', requestPath: '/v1internal:generateContent' });
    expect(read()).toBe('unknown');
    recordUpstreamEndpointSuccess({ ...context, endpoint: 'chat' });
    expect(read()).toBe('supported');
    expect(read(15)).toBe('unknown');
    vi.advanceTimersByTime(24 * 3600_000);
    expect(read()).toBe('unknown');
    recordUpstreamEndpointFailure({ ...context, endpoint: 'chat', status: 404, errorText: 'unknown endpoint' });
    expect(read()).toBe('unsupported');
    vi.advanceTimersByTime(6 * 3600_000);
    expect(read()).toBe('unknown');
  });
});

it('构造器改用其他协议时，计数与选路都以当前请求能使用的协议为准', () => {
  const gemini = { platform: 'gemini' };
  expect(channelProtocolSupport(gemini, 'chat', { hasAssistantToolCallHistory: true })).toBe('unsupported');
  expect(channelProtocolSupport(gemini, 'chat', { hasRemoteDocumentUrl: true })).toBe('unsupported');
  expect(channelProtocolSupport({ platform: 'claude' }, 'messages', { hasRemoteDocumentUrl: true })).toBe('supported');
  expect(channelProtocolSupport({ platform: 'new-api', runtime: 'supported' }, 'messages', {
    wantsContinuationAwareResponses: true,
  })).toBe('unsupported');
});
