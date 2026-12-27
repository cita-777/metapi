import { invalidRequest } from '../../canonical/envelope.js';
import { readOpenAiFormat } from '../../canonical/outputFormat.js';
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
    if (readOpenAiFormat(parsed.value.upstreamBody.response_format, 'chat') === null) {
      return { error: invalidRequest('Invalid or unsupported response_format') };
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
