import { describe, expect, it } from 'vitest';
import {
  fromTransformerMetadataRecord,
  toTransformerMetadataRecord,
  type TransformerMetadata,
} from './normalized.js';

describe('shared normalized helpers', () => {
  it('round-trips shared transformer metadata through transport-safe records', () => {
    const metadata: TransformerMetadata = {
      promptCacheKey: 'cache-key',
      truncation: 'auto',
      serviceTier: 'priority',
      citations: [{ uri: 'https://example.com/citation' }],
      thoughtSignature: 'sig-final',
      thoughtSignatures: ['sig-tool', 'sig-final'],
      geminiSafetySettings: [{ category: 'SAFE', threshold: 'BLOCK_NONE' }],
      geminiImageConfig: { aspectRatio: '16:9' },
      groundingMetadata: [{ webSearchQueries: ['cats'] }],
      usageMetadata: { totalTokenCount: 42 },
      passthrough: {
        cachedContent: 'cached/item-1',
        toolConfig: { functionCallingConfig: { mode: 'ANY' } },
      },
    };

    expect(fromTransformerMetadataRecord(toTransformerMetadataRecord(metadata))).toEqual(metadata);
  });
});
