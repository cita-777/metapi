import { isDeepStrictEqual } from 'node:util';
import { isRecord } from '../../../shared/values.js';
import { invalidRequest } from '../../canonical/envelope.js';
import { readOpenAiFormat } from '../../canonical/outputFormat.js';
import type { ProtocolParseResult } from '../../contracts.js';
import { createProtocolRequestEnvelope } from '../../shared/protocolModel.js';
import { sanitizeResponsesBodyForProxy } from './conversion.js';
import type {
  OpenAiResponsesParsedRequest,
  OpenAiResponsesRequestEnvelope,
} from './model.js';

export const openAiResponsesInbound = {
  parse(
    body: unknown,
    options?: { defaultEncryptedReasoningInclude?: boolean },
  ): ProtocolParseResult<OpenAiResponsesRequestEnvelope> {
    const rawBody = isRecord(body) ? body : {};
    const requestedModel = typeof rawBody.model === 'string' ? rawBody.model.trim() : '';
    if (!requestedModel) {
      return { error: invalidRequest('model is required') };
    }

    const format = readOpenAiFormat(isRecord(rawBody.text) ? rawBody.text.format : undefined, 'responses');
    const legacyFormat = readOpenAiFormat(rawBody.response_format, 'chat');
    if (format === null || legacyFormat === null || (format && legacyFormat && !isDeepStrictEqual(format, legacyFormat))) {
      return { error: invalidRequest('Invalid or unsupported text.format or response_format') };
    }

    const isStream = rawBody.stream === true;
    const normalizedBody = sanitizeResponsesBodyForProxy(
      format && legacyFormat ? { ...rawBody, response_format: undefined } : rawBody,
      requestedModel,
      isStream,
      { defaultEncryptedReasoningInclude: options?.defaultEncryptedReasoningInclude },
    );

    return {
      value: createProtocolRequestEnvelope({
        protocol: 'openai/responses',
        model: requestedModel,
        stream: isStream,
        rawBody: body,
        parsed: {
          normalizedBody,
        } satisfies OpenAiResponsesParsedRequest,
      }),
    };
  },
};
