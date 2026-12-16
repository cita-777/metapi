import { describe, expect, it } from 'vitest';
import { detectDownstreamClientContext } from './downstreamClientContext.js';

describe('detectDownstreamClientContext', () => {
  it('reads a generic client session from session-affinity headers', () => {
    const context = detectDownstreamClientContext({
      downstreamPath: '/v1/chat/completions',
      headers: {
        'user-agent': 'pi/1.10.0',
        'x-session-affinity': 'pi-session-abc',
      },
      body: { messages: [{ role: 'user', content: 'hi' }] },
    });
    expect(context.clientKind).toBe('generic');
    expect(context.sessionId).toBe('pi-session-abc');
    expect(context.traceHint).toBe('pi-session-abc');
  });

  it('ignores per-request ids and falls back to no session', () => {
    const context = detectDownstreamClientContext({
      downstreamPath: '/v1/chat/completions',
      headers: {
        'user-agent': 'some-sdk/1.0',
        'x-request-id': 'per-request-id',
      },
      body: { messages: [{ role: 'user', content: 'hi' }] },
    });
    expect(context.sessionId).toBeUndefined();
  });
});
