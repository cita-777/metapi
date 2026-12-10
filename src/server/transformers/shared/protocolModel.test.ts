import { describe, expect, it } from 'vitest';

import { createProtocolRequestEnvelope } from './protocolModel.js';

describe('protocolModel', () => {
  it('creates protocol request envelopes with shared top-level fields', () => {
    const envelope = createProtocolRequestEnvelope({
      protocol: 'openai/chat',
      model: 'gpt-5',
      stream: true,
      rawBody: { model: 'gpt-5', stream: true },
      parsed: { requestedModel: 'gpt-5', isStream: true },
      metadata: { serviceTier: 'priority' },
    });

    expect(envelope).toEqual({
      protocol: 'openai/chat',
      model: 'gpt-5',
      stream: true,
      rawBody: { model: 'gpt-5', stream: true },
      parsed: { requestedModel: 'gpt-5', isStream: true },
      metadata: { serviceTier: 'priority' },
    });
  });
});
