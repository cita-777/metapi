import type { StreamTransformContext } from '../../shared/normalized.js';
import { hasPartialToolArguments } from '../../shared/protocolLifecycle.js';
import { isNonNullObject } from '../../../shared/values.js';
import { hasChatRefusalOrAudio } from '../../shared/messageText.js';
import type {
  OpenAiChatChoice,
  OpenAiChatChoiceDelta,
  OpenAiChatNormalizedFinalResponse,
  OpenAiChatNormalizedStreamEvent,
  OpenAiChatToolCall,
  OpenAiChatUsageDetails,
} from './model.js';
import { mergeChatUsageDetails } from './helpers.js';

function pushUniqueAnnotation(
  annotations: Array<Record<string, unknown>>,
  seenUrls: Set<string>,
  candidate: Record<string, unknown>,
) {
  const citation = isNonNullObject(candidate.url_citation) ? candidate.url_citation : null;
  const url = citation && typeof citation.url === 'string' ? citation.url.trim() : '';
  if (!url || seenUrls.has(url)) return;
  seenUrls.add(url);
  annotations.push(candidate);
}

type ChoiceAggregate = {
  index: number;
  role?: 'assistant';
  content: string[];
  reasoning: string[];
  hasRefusalOrAudio: boolean;
  toolCalls: Map<number, OpenAiChatToolCall>;
  nextToolIndex: number;
  finishReason: string | null;
  annotations: Array<Record<string, unknown>>;
  annotationUrls: Set<string>;
  citations: Set<string>;
};

export type OpenAiChatAggregateState = {
  choices: Map<number, ChoiceAggregate>;
  citations: Set<string>;
  usageDetails?: OpenAiChatUsageDetails;
};

function createChoiceAggregate(index: number): ChoiceAggregate {
  return {
    index,
    role: undefined,
    content: [],
    reasoning: [],
    hasRefusalOrAudio: false,
    toolCalls: new Map(),
    nextToolIndex: 0,
    finishReason: null,
    annotations: [],
    annotationUrls: new Set<string>(),
    citations: new Set<string>(),
  };
}

function getChoiceAggregate(state: OpenAiChatAggregateState, index: number): ChoiceAggregate {
  const existing = state.choices.get(index);
  if (existing) return existing;
  const created = createChoiceAggregate(index);
  state.choices.set(index, created);
  return created;
}

function applyChoiceDelta(choice: ChoiceAggregate, event: OpenAiChatChoiceDelta) {
  if (event.role) choice.role = event.role;
  if (event.contentDelta) choice.content.push(event.contentDelta);
  if (event.reasoningDelta) choice.reasoning.push(event.reasoningDelta);
  choice.hasRefusalOrAudio ||= !!event.refusalDelta?.trim() || hasChatRefusalOrAudio(event.source?.delta ?? event.source?.message);
  if (event.finishReason) choice.finishReason = event.finishReason;
  if (event.toolCallDeltas) {
    for (const delta of event.toolCallDeltas) {
      if (!delta.id && !delta.name && !delta.argumentsDelta) continue;
      const index = Number.isFinite(delta.index) ? Math.max(0, Math.trunc(delta.index)) : choice.nextToolIndex;
      let existing = choice.toolCalls.get(index);
      if (!existing) {
        existing = { id: '', name: '', arguments: '' };
        choice.toolCalls.set(index, existing);
        choice.nextToolIndex = Math.max(choice.nextToolIndex, index + 1);
      }
      if (delta.id) existing.id = delta.id;
      if (delta.name) existing.name = delta.name;
      if (delta.argumentsDelta) existing.arguments += delta.argumentsDelta;
    }
  }
  if (event.annotations) {
    for (const annotation of event.annotations) {
      pushUniqueAnnotation(choice.annotations, choice.annotationUrls, annotation);
    }
  }
  if (event.citations) {
    for (const citation of event.citations) {
      const url = citation.trim();
      if (url) choice.citations.add(url);
    }
  }
}

export function createOpenAiChatAggregateState(): OpenAiChatAggregateState {
  return {
    choices: new Map<number, ChoiceAggregate>(),
    citations: new Set<string>(),
    usageDetails: undefined,
  };
}

export function applyOpenAiChatStreamEvent(
  state: OpenAiChatAggregateState,
  event: OpenAiChatNormalizedStreamEvent,
): OpenAiChatAggregateState {
  // 空 choices 只包含块级信息，不代表第 0 个 choice 发生了变化。
  const choiceEvents = event.choiceEvents ?? [{
    index: event.choiceIndex ?? 0,
    role: event.role,
    contentDelta: event.contentDelta,
    refusalDelta: event.refusalDelta,
    reasoningDelta: event.reasoningDelta,
    toolCallDeltas: event.toolCallDeltas,
    finishReason: event.finishReason,
    annotations: event.annotations,
    citations: event.citations,
  } satisfies OpenAiChatChoiceDelta];

  for (const choiceEvent of choiceEvents) {
    const choice = getChoiceAggregate(state, choiceEvent.index);
    applyChoiceDelta(choice, choiceEvent);
  }

  if (event.citations) {
    for (const citation of event.citations) {
      const url = citation.trim();
      if (url) state.citations.add(url);
    }
  }
  for (const choice of state.choices.values()) {
    for (const citation of choice.citations) state.citations.add(citation);
  }

  state.usageDetails = mergeChatUsageDetails(state.usageDetails, event.usageDetails);
  return state;
}

function finishReasonFor(choice: ChoiceAggregate) {
  return choice.finishReason || (choice.toolCalls.size > 0 ? 'tool_calls' : 'stop');
}

export function hasMeaningfulChatAggregateOutput(chatAggregateState: OpenAiChatAggregateState | null) {
  if (!chatAggregateState) return false;
  for (const choice of chatAggregateState.choices.values()) {
    if (choice.content.length > 0) return true;
    if (choice.reasoning.length > 0) return true;
    if (choice.finishReason === 'content_filter' || choice.hasRefusalOrAudio) return true;
    if (choice.toolCalls.size > 0) return true;
  }
  return false;
}

export function hasIncompleteChatTool(
  state: OpenAiChatAggregateState,
  context: StreamTransformContext,
  choiceIndex?: number,
): boolean {
  if (context.messageToolInputs?.size) return true;
  for (const choice of state.choices.values()) {
    if (choiceIndex !== undefined && choice.index !== choiceIndex) continue;
    for (const [index, tool] of choice.toolCalls) {
      if (context.responsesCustomTools?.[index]) continue;
      if (hasPartialToolArguments(tool.arguments)) return true;
    }
  }
  return false;
}

export function unfinishedChatChoices(state: OpenAiChatAggregateState, reason?: 'error'): OpenAiChatChoiceDelta[] {
  return Array.from(state.choices.values())
    .filter((choice) => !choice.finishReason)
    .map((choice) => ({ index: choice.index, finishReason: reason ?? finishReasonFor(choice) }));
}

export function finalizeOpenAiChatAggregate(
  state: OpenAiChatAggregateState,
  normalized: OpenAiChatNormalizedFinalResponse,
): OpenAiChatNormalizedFinalResponse {
  if (state.choices.size === 0 && state.citations.size === 0 && !state.usageDetails) {
    return normalized;
  }

  const finalizedChoices: OpenAiChatChoice[] = Array.from(state.choices.values())
    .sort((left, right) => left.index - right.index)
    .map((choice) => ({
      index: choice.index,
      ...(choice.role ? { role: choice.role } : {}),
      content: choice.content.join(''),
      reasoningContent: choice.reasoning.join(''),
      toolCalls: Array.from(choice.toolCalls).sort(([left], [right]) => left - right).map(([, tool]) => tool),
      finishReason: finishReasonFor(choice),
      ...(choice.annotations.length > 0 ? { annotations: choice.annotations } : {}),
      ...(choice.citations.size > 0 ? { citations: Array.from(choice.citations).sort() } : {}),
    }));

  const primaryChoice = finalizedChoices.at(0);
  const mergedChoices = finalizedChoices.length > 0 ? finalizedChoices : normalized.choices;

  return {
    ...normalized,
    content: primaryChoice?.content || normalized.content,
    reasoningContent: primaryChoice?.reasoningContent || normalized.reasoningContent,
    finishReason: primaryChoice?.finishReason || normalized.finishReason,
    toolCalls: primaryChoice?.toolCalls.length ? primaryChoice.toolCalls : normalized.toolCalls,
    annotations: primaryChoice?.annotations?.length ? primaryChoice.annotations : normalized.annotations,
    citations: state.citations.size > 0 ? Array.from(state.citations).sort() : normalized.citations,
    usageDetails: mergeChatUsageDetails(normalized.usageDetails, state.usageDetails),
    ...(mergedChoices?.length ? { choices: mergedChoices } : {}),
  };
}
