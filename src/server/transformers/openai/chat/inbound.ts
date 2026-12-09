import { parseDownstreamChatRequest } from '../../shared/normalized.js';
import type { ProtocolParseResult } from '../../contracts.js';
import { createProtocolRequestEnvelope } from '../../shared/protocolModel.js';
import { extractChatRequestMetadata } from './helpers.js';
import type { OpenAiChatRequestEnvelope } from './model.js';

export const openAiChatInbound = {
  parse(body: unknown): ProtocolParseResult<OpenAiChatRequestEnvelope> {
    const parsed = parseDownstreamChatRequest(body, 'openai');
    if (parsed.error) {
      return { error: parsed.error };
    }
    const metadata = extractChatRequestMetadata(body);
    return {
      value: createProtocolRequestEnvelope({
        protocol: 'openai/chat',
        model: parsed.value.requestedModel,
        stream: parsed.value.isStream,
        rawBody: body,
        parsed: parsed.value,
        ...(metadata ? { metadata } : {}),
      }),
    };
  },
};
