import type {
  NormalizedFinalResponse,
  NormalizedStreamEvent,
  ParsedDownstreamChatRequest,
} from '../../shared/normalized.js';
import type { ProtocolRequestEnvelope } from '../../shared/protocolModel.js';

export type OpenAiChatAudioRequest = {
  format?: string;
  voice?: string;
  [key: string]: unknown;
};

export type OpenAiChatRequestMetadata = {
  modalities?: string[];
  audio?: OpenAiChatAudioRequest;
  reasoningEffort?: string;
  reasoningBudget?: number;
  reasoningSummary?: string;
  serviceTier?: string;
  topLogprobs?: number;
  logitBias?: Record<string, number>;
  promptCacheKey?: string;
  safetyIdentifier?: string;
  verbosity?: string;
  responseFormat?: unknown;
  streamOptionsIncludeUsage?: boolean | null;
};

export type OpenAiChatUsageDetails = {
  prompt_tokens_details?: Record<string, number>;
  completion_tokens_details?: Record<string, number>;
};

export type OpenAiChatParsedRequest = ParsedDownstreamChatRequest;
export type OpenAiChatRequestEnvelope = ProtocolRequestEnvelope<
  'openai/chat',
  OpenAiChatParsedRequest,
  OpenAiChatRequestMetadata
>;

export type OpenAiChatToolCall = {
  index?: number;
  source?: Record<string, unknown>;
  id: string;
  name: string;
  arguments: string;
};

export type OpenAiChatChoice = {
  index: number;
  source?: Record<string, unknown>;
  role?: 'assistant';
  content: string;
  refusal?: string;
  reasoningContent: string;
  toolCalls: OpenAiChatToolCall[];
  finishReason: string;
  annotations?: Array<Record<string, unknown>>;
  citations?: string[];
};

export type OpenAiChatNormalizedFinalResponse = NormalizedFinalResponse & {
  chatPayload?: Record<string, unknown>;
  choices?: OpenAiChatChoice[];
  annotations?: Array<Record<string, unknown>>;
  citations?: string[];
  usageDetails?: OpenAiChatUsageDetails;
  usagePayload?: Record<string, unknown>;
};

export type OpenAiChatChoiceDelta = {
  index: number;
  source?: Record<string, unknown>;
  flushBeforeFinish?: boolean;
  role?: 'assistant';
  contentDelta?: string;
  refusalDelta?: string;
  reasoningDelta?: string;
  toolCallDeltas?: NormalizedStreamEvent['toolCallDeltas'];
  finishReason?: string | null;
  annotations?: Array<Record<string, unknown>>;
  citations?: string[];
};

export type OpenAiChatNormalizedStreamEvent = NormalizedStreamEvent & {
  chatPayload?: Record<string, unknown>;
  choiceIndex?: number;
  choiceEvents?: OpenAiChatChoiceDelta[];
  annotations?: Array<Record<string, unknown>>;
  citations?: string[];
  usageDetails?: OpenAiChatUsageDetails;
  usagePayload?: Record<string, unknown>;
};
