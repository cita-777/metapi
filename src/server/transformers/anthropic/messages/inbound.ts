import { truncateNonNegativeInteger } from '../../../shared/numbers.js';
import { invalidRequest } from '../../canonical/envelope.js';
import { readMessagesFormat, toChatFormat } from '../../canonical/outputFormat.js';
import type { ProtocolParseResult } from '../../contracts.js';
import { asTrimmedString, isRecord } from '../../../shared/values.js';
import { readRawMessageText } from '../../shared/messageText.js';
import { parseDownstreamChatRequest, type ParsedDownstreamChatRequest } from '../../shared/normalized.js';
import { createProtocolRequestEnvelope, type ProtocolRequestEnvelope } from '../../shared/protocolModel.js';
import { validateAnthropicMessagesBody } from './conversion.js';

function validateMaxTokens(body: Record<string, unknown>): { statusCode: number; payload: unknown } | undefined {
  const maxTokens = truncateNonNegativeInteger(body.max_tokens ?? body.maxTokens);
  if (maxTokens > 0) return undefined;
  return invalidRequest('max_tokens is required and must be positive');
}

function validateSystemPrompts(body: Record<string, unknown>): { statusCode: number; payload: unknown } | undefined {
  const system = body.system;
  if (system === undefined || system === null || typeof system === 'string') return undefined;
  if (!Array.isArray(system)) return undefined;

  for (const entry of system) {
    if (typeof entry === 'string') continue;
    if (!isRecord(entry)) {
      return invalidRequest('system prompt must be text');
    }

    const type = asTrimmedString(entry.type).toLowerCase();
    if (type && type !== 'text') {
      return invalidRequest('system prompt must be text');
    }
  }

  return undefined;
}

function sanitizeAnthropicInboundBody(
  body: Record<string, unknown>,
): { sanitizedBody?: Record<string, unknown>; error?: { statusCode: number; payload: unknown } } {
  const maxTokensError = validateMaxTokens(body);
  if (maxTokensError) return { error: maxTokensError };

  const systemError = validateSystemPrompts(body);
  if (systemError) return { error: systemError };

  return validateAnthropicMessagesBody(body, {
    autoOptimizeCacheControls: false,
  });
}

export const anthropicMessagesInbound = {
  parse(body: unknown): ProtocolParseResult<ProtocolRequestEnvelope<'anthropic/messages', ParsedDownstreamChatRequest>> {
    const rawBody = isRecord(body) ? body : null;
    const inboundValidation = rawBody ? sanitizeAnthropicInboundBody(rawBody) : null;
    if (inboundValidation?.error) {
      return { error: inboundValidation.error };
    }

    const effectiveBody = inboundValidation?.sanitizedBody;
    const parsed = parseDownstreamChatRequest(
      Array.isArray(effectiveBody?.system)
        ? { ...effectiveBody, system: readRawMessageText(effectiveBody.system).content }
        : effectiveBody ?? body,
      'claude',
    );
    if (parsed.error) {
      return { error: parsed.error };
    }
    if (inboundValidation?.sanitizedBody) {
      const format = readMessagesFormat(inboundValidation.sanitizedBody.output_config);
      if (format === null) return { error: invalidRequest('Invalid or unsupported output_config.format') };
      if (format) parsed.value.upstreamBody.response_format = toChatFormat(format);
      parsed.value.claudeOriginalBody = inboundValidation.sanitizedBody;
    }

    return {
      value: createProtocolRequestEnvelope({
        protocol: 'anthropic/messages',
        model: parsed.value.requestedModel,
        stream: parsed.value.isStream,
        rawBody: body,
        parsed: parsed.value,
      }),
    };
  },
};
