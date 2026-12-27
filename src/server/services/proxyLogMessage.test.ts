import { describe, expect, it } from 'vitest';
import type { ProxyProtocolObservation } from '../../shared/proxyLogMeta.js';
import { composeProxyLogMessage, projectProxyLogMessage } from './proxyLogMessage.js';

describe('composeProxyLogMessage', () => {
  it('只识别本次写入的协议记录，保留以有效 wire 文本开头的报错', () => {
    const errorMessage = '[wire:1|responses|sse|completed|/v1/responses,sse,body] upstream failed';
    const protocol: ProxyProtocolObservation = {
      downstreamProtocol: 'chat', downstreamTransport: 'http', streamEndReason: null, dispatches: [],
    };
    const stored = composeProxyLogMessage({ protocol, errorMessage });
    expect(stored).toBe(`[wire:1|chat|http|] ${errorMessage}`);
    expect(projectProxyLogMessage(stored)).toMatchObject({ protocol, errorMessage, messageText: errorMessage });
    const fields = { downstreamPath: '/v1/chat/completions', errorMessage };
    const withoutProtocol = composeProxyLogMessage(fields);
    expect(projectProxyLogMessage(withoutProtocol)).toMatchObject({
      errorMessage: `[downstream:/v1/chat/completions] ${errorMessage}`, messageText: errorMessage,
    });
    expect(projectProxyLogMessage(withoutProtocol).protocol).toBeUndefined();
  });

  it('omits only the optional protocol prefix when it would exceed the MySQL TEXT byte limit', () => {
    const protocol: ProxyProtocolObservation = {
      downstreamProtocol: 'responses', downstreamTransport: 'http', streamEndReason: null, dispatches: [],
    };
    const fields = { downstreamPath: '/v1/responses', sessionId: '测试' };
    const prefix = composeProxyLogMessage({ ...fields, protocol })!;
    const errorMessage = '错'.repeat(20_000) + 'x'.repeat(65_535 - Buffer.byteLength(prefix + ' ') - 60_000);
    const exact = composeProxyLogMessage({ ...fields, protocol, errorMessage })!;
    expect(Buffer.byteLength(exact)).toBe(65_535);
    expect(exact.startsWith('[wire:')).toBe(true);
    const longer = { ...fields, errorMessage: errorMessage + '!' };
    expect(composeProxyLogMessage({ ...longer, protocol }) === composeProxyLogMessage(longer)).toBe(true);
  });

  it('adds downstream path metadata before plain errors', () => {
    expect(composeProxyLogMessage({
      downstreamPath: '/v1/responses',
      errorMessage: 'upstream failed',
    })).toBe('[downstream:/v1/responses] upstream failed');
  });

  it('keeps existing upstream metadata and avoids duplicate prefixes', () => {
    expect(composeProxyLogMessage({
      downstreamPath: '/v1/responses',
      errorMessage: '[upstream:/v1/chat/completions] bad request',
    })).toBe('[downstream:/v1/responses] [upstream:/v1/chat/completions] bad request');
  });

  it('returns metadata-only message when no error text exists', () => {
    expect(composeProxyLogMessage({
      downstreamPath: '/v1/chat/completions',
      upstreamPath: '/v1/messages',
      errorMessage: null,
    })).toBe('[downstream:/v1/chat/completions] [upstream:/v1/messages]');
  });

  it('returns null when nothing can be recorded', () => {
    expect(composeProxyLogMessage({
      downstreamPath: null,
      upstreamPath: null,
      errorMessage: '',
    })).toBe(null);
  });

  it('adds client and session metadata ahead of path metadata', () => {
    expect(composeProxyLogMessage({
      clientKind: 'codex',
      sessionId: 'codex-session-123',
      downstreamPath: '/v1/responses',
      errorMessage: 'upstream failed',
    })).toBe('[client:codex] [session:codex-session-123] [downstream:/v1/responses] upstream failed');
  });

  it('reuses existing client and session metadata without duplication', () => {
    expect(composeProxyLogMessage({
      clientKind: 'claude_code',
      sessionId: 'session-123',
      downstreamPath: '/v1/messages',
      errorMessage: '[client:claude_code] [session:session-123] [upstream:/v1/messages] bad request',
    })).toBe('[client:claude_code] [session:session-123] [downstream:/v1/messages] [upstream:/v1/messages] bad request');
  });
});
