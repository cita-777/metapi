import assert from 'node:assert/strict';
import { cloneJsonValue } from '../../shared/values.js';
import type { CanonicalTool, CanonicalToolChoice } from './tools.js';
import type { CanonicalAttachment } from './attachments.js';
import type {
  CanonicalCliProfile,
  CanonicalContinuation,
  CanonicalMessage,
  CanonicalOperation,
  CanonicalOutputFormat,
  CanonicalReasoningRequest,
  CanonicalRequestEnvelope,
  CanonicalSurface,
} from './types.js';
import { normalizeCanonicalContinuation } from './continuationBridge.js';

export type CreateCanonicalRequestEnvelopeInput = {
  operation?: CanonicalOperation;
  surface: CanonicalSurface;
  cliProfile?: CanonicalCliProfile;
  requestedModel: string;
  stream?: boolean;
  messages?: CanonicalMessage[];
  reasoning?: CanonicalReasoningRequest;
  outputFormat?: CanonicalOutputFormat;
  tools?: CanonicalTool[];
  toolChoice?: CanonicalToolChoice;
  continuation?: CanonicalContinuation;
  metadata?: Record<string, unknown>;
  passthrough?: Record<string, unknown>;
  attachments?: CanonicalAttachment[];
};

export function createCanonicalRequestEnvelope(
  input: CreateCanonicalRequestEnvelopeInput,
): CanonicalRequestEnvelope {
  const requestedModel = input.requestedModel.trim();
  assert(requestedModel, 'canonical request requires requestedModel');
  const continuation = normalizeCanonicalContinuation(input.continuation);

  return {
    operation: input.operation ?? 'generate',
    surface: input.surface,
    cliProfile: input.cliProfile ?? 'generic',
    requestedModel,
    stream: input.stream === true,
    messages: input.messages ?? [],
    ...(input.outputFormat ? { outputFormat: input.outputFormat } : {}),
    ...(input.reasoning ? { reasoning: input.reasoning } : {}),
    ...(input.tools?.length ? { tools: input.tools } : {}),
    ...(input.toolChoice !== undefined ? { toolChoice: input.toolChoice } : {}),
    ...(continuation ? { continuation } : {}),
    ...(input.metadata ? { metadata: input.metadata } : {}),
    ...(input.passthrough ? { passthrough: input.passthrough } : {}),
    ...(input.attachments?.length
      ? { attachments: cloneJsonValue(input.attachments) }
      : {}),
  };
}

export function invalidRequest(message: string): { statusCode: number; payload: unknown } {
  return {
    statusCode: 400,
    payload: {
      error: {
        message,
        type: 'invalid_request_error',
      },
    },
  };
}
