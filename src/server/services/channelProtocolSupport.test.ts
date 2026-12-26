import { afterEach, describe, expect, it, vi } from 'vitest';
import { channelProtocolSupport, readChannelProtocolEvidence } from './channelProtocolSupport.js';
import { recordUpstreamEndpointFailure, recordUpstreamEndpointSuccess, resetUpstreamEndpointRuntimeState } from './upstreamEndpointRuntimeMemory.js';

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

  it('does not treat a suggested fallback as proof or reuse evidence from a different account', () => {
    vi.useFakeTimers();
    const context = { siteId: 11, accountId: 12, modelName: 'model', downstreamFormat: 'openai' as const };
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
