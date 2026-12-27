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

    const format = isRecord(rawBody.text) ? rawBody.text.format : undefined;
    if ((format !== undefined && rawBody.response_format !== undefined)
      || readOpenAiFormat(format, 'responses') === null || readOpenAiFormat(rawBody.response_format, 'chat') === null) {
      return { error: invalidRequest('Invalid or unsupported text.format or response_format') };
    }

    const isStream = rawBody.stream === true;
    const normalizedBody = sanitizeResponsesBodyForProxy(
      rawBody,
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
