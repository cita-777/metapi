import { afterEach, describe, expect, it, vi } from 'vitest';
import { channelProtocolSupport, readChannelProtocolEvidence } from './channelProtocolSupport.js';
import {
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

  it('shares actual Messages results across clients without sharing routing preferences', () => {
    vi.useFakeTimers();
    const chat = { ...messages, downstreamFormat: 'openai' as const };
    recordUpstreamEndpointSuccess(chat);
    expect(readChannelProtocolEvidence(messages, 'messages')).toBe('supported');
    expect(readChannelProtocolEvidence(messages, 'chat')).toBe('unknown');
    expect(getUpstreamEndpointRuntimeStateSnapshot(chat).preferredEndpoint).toBe('messages');
    expect(getUpstreamEndpointRuntimeStateSnapshot(messages).preferredEndpoint).toBeNull();
    recordUpstreamEndpointFailure({ ...chat, status: 404 });
    expect(readChannelProtocolEvidence(messages, 'messages')).toBe('unsupported');
    expect(getUpstreamEndpointRuntimeStateSnapshot(messages).blockedEndpoints).toEqual([]);
    vi.advanceTimersByTime(6 * 3600_000);
    expect(readChannelProtocolEvidence(messages, 'messages')).toBe('unknown');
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
    recordUpstreamEndpointFailure({ ...current, status: 404 });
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
    recordUpstreamEndpointFailure({ ...context, endpoint: 'chat', status: 404 });
    expect(read()).toBe('unsupported');
    vi.advanceTimersByTime(6 * 3600_000);
    expect(read()).toBe('unknown');
  });
});
