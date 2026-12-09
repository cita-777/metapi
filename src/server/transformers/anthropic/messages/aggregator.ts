import { type NormalizedStreamEvent } from '../../shared/normalized.js';

export type AnthropicAggregatedContentBlock =
  | {
    type: 'text';
    text: string;
  }
  | {
    type: 'thinking';
    thinking: string;
    signature: string;
  }
  | {
    type: 'redacted_thinking';
    data: string;
  }
  | {
    type: 'tool_use';
    id: string;
    name: string;
    inputJson: string;
  };

export type AnthropicStreamExtension = {
  signatureDelta?: string;
  redactedThinkingData?: string;
  startBlock?: {
    kind: 'thinking' | 'text' | 'tool_use' | 'redacted_thinking';
    index?: number;
  };
  stopBlockIndex?: number | null;
};

export type AnthropicExtendedStreamEvent = NormalizedStreamEvent & {
  anthropic?: AnthropicStreamExtension;
};

export type AnthropicBlockLifecycleEntry = {
  kind: 'thinking' | 'redacted_thinking';
  phase: 'start' | 'stop';
  index?: number;
};

export type AnthropicMessagesAggregateState = {
  text: string[];
  reasoning: string[];
  redactedReasoning: string[];
  signatures: string[];
  toolCalls: Record<number, { id: string; name: string; arguments: string }>;
  finishReason: string | null;
  pendingSignature: string | null;
  thinkingBlockIndex: number | null;
  redactedBlockIndexes: number[];
  blockLifecycle: AnthropicBlockLifecycleEntry[];
  contentBlocks: AnthropicAggregatedContentBlock[];
  textBlockOrder: number | null;
  thinkingBlockOrder: number | null;
  redactedBlockOrders: Record<number, number>;
  toolBlockOrders: Record<number, number>;
};

export function createAnthropicMessagesAggregateState(): AnthropicMessagesAggregateState {
  return {
    text: [],
    reasoning: [],
    redactedReasoning: [],
    signatures: [],
    toolCalls: {},
    finishReason: null,
    pendingSignature: null,
    thinkingBlockIndex: null,
    redactedBlockIndexes: [],
    blockLifecycle: [],
    contentBlocks: [],
    textBlockOrder: null,
    thinkingBlockOrder: null,
    redactedBlockOrders: {},
    toolBlockOrders: {},
  };
}
