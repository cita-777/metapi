import { describe, expect, it } from 'vitest';

import {
  decodeAnthropicReasoningSignature,
  decodeOpenAiEncryptedReasoning,
} from './reasoningTransport.js';

describe('reasoning transport codecs', () => {
  it('decodes provider-tagged reasoning signatures', () => {
    expect(decodeAnthropicReasoningSignature('metapi:anthropic-signature:anthropic-sig')).toBe('anthropic-sig');
    expect(decodeOpenAiEncryptedReasoning('metapi:openai-encrypted-reasoning:openai-enc')).toBe('openai-enc');
  });
});
