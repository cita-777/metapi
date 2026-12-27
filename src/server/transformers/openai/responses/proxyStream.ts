import { isNonNullObject, parseJsonSafe } from '../../../shared/values.js';
import { createGeminiStreamNormalizer } from '../../gemini/generate-content/streamBridge.js';
import { classifyResponsesStreamEvent, createProxyStreamLifecycle, createUpstreamStreamCompletion, hasPartialToolArguments } from '../../shared/protocolLifecycle.js';
import { type ParsedSseEvent } from '../../shared/normalized.js';
import { completeResponsesStream, createOpenAiResponsesAggregateState, failResponsesStream, flushPendingResponsesText, getResponsesStreamFailureMessage, serializeConvertedResponsesEvents } from './aggregator.js';
import {
  hasMeaningfulResponsesOutputItem,
  hasMeaningfulResponsesPayloadOutput,
  openAiResponsesStream,
  preserveMeaningfulResponsesTerminalPayload,
  serializeResponsesUpstreamFinalAsStream,
} from './streamBridge.js';
import { config } from '../../../config.js';

type StreamReader = {
  read(): Promise<{ done: boolean; value?: Uint8Array }>;
  cancel(reason?: unknown): Promise<unknown>;
  releaseLock(): void;
};

type ResponseSink = {
  end(): void;
};

type ResponsesProxyStreamResult = {
  status: 'completed' | 'failed';
  errorMessage: string | null;
};

type ResponsesProxyStreamSessionInput = {
  modelName: string;
  successfulUpstreamPath: string;
  expectedChoices?: number;
  getUsage: () => {
    promptTokens: number;
    completionTokens: number;
    totalTokens: number;
    cacheReadTokens: number;
    cacheCreationTokens: number;
    promptTokensIncludeCache: boolean | null;
  };
  onParsedPayload?: (payload: unknown) => void;
  writeLines: (lines: string[]) => void;
  writeRaw: (chunk: string) => void;
};

function hasMeaningfulAggregateOutput(state: ReturnType<typeof createOpenAiResponsesAggregateState>): boolean {
  return state.outputItems.some((item) => hasMeaningfulResponsesOutputItem(item));
}

export function shouldFailEmptyResponsesCompletion(input: {
  payload: unknown;
  hasOutput: boolean;
  usage: {
    promptTokens: number;
    completionTokens: number;
    totalTokens: number;
  };
}): boolean {
  if (!config.proxyEmptyContentFailEnabled) return false;
  const responsePayload = isNonNullObject(input.payload) && isNonNullObject(input.payload.response)
    ? input.payload.response
    : null;
  if (input.hasOutput) return false;
  if (responsePayload && hasMeaningfulResponsesPayloadOutput(responsePayload)) return false;
  return input.usage.completionTokens <= 0;
}

export { classifyResponsesStreamEvent };

export function createResponsesProxyStreamSession(input: ResponsesProxyStreamSessionInput) {
  const streamContext = openAiResponsesStream.createContext(input.modelName);
  const responsesState = createOpenAiResponsesAggregateState(input.modelName);
  const completion = createUpstreamStreamCompletion(input.successfulUpstreamPath, input.expectedChoices);
  responsesState.nativeResponses = completion.protocol === 'responses';
  if (completion.protocol === 'messages') {
    // Responses 把参数累计在对应的输出项里，正文和推理也占用输出下标。
    streamContext.readMessageToolArguments = (index) => {
      const outputIndex = responsesState.toolOutputIndices.get(index);
      return outputIndex === undefined ? undefined : responsesState.outputItems[outputIndex]?.arguments;
    };
  }
  const adaptGemini = completion.protocol === 'gemini' ? createGeminiStreamNormalizer(streamContext) : null;
  let finalized = false;
  let terminalResult: ResponsesProxyStreamResult = { status: 'completed', errorMessage: null };

  const fail = (payload: unknown, interrupted = false) => {
    if (finalized) return;
    finalized = true;
    terminalResult = { status: 'failed', errorMessage: getResponsesStreamFailureMessage(payload) };
    input.writeLines(failResponsesStream(responsesState, streamContext, input.getUsage(), payload, interrupted));
  };

  const closeOut = (done = false) => {
    if (finalized) return;
    const brokenTool = !responsesState.nativeResponses && (streamContext.messageToolInputs?.size || responsesState.outputItems.some(
      (item) => item?.type === 'function_call' && hasPartialToolArguments(item.arguments),
    ));
    if (brokenTool || !(done ? completion.acceptDone() : completion.confirmed)) {
      fail({ error: { message: brokenTool ? 'Incomplete upstream tool input' : completion.missing } }, true);
      return;
    }
    finalized = true;
    input.writeLines(completeResponsesStream(responsesState, streamContext, input.getUsage(), completion.limited));
  };

  const handleEventBlock = (eventBlock: ParsedSseEvent): boolean => {
    if (eventBlock.data === '[DONE]' && !classifyResponsesStreamEvent(eventBlock, null).isFailureEvent) {
      closeOut(true);
      return true;
    }

    const raw = parseJsonSafe<unknown>(eventBlock.data);
    const parsedPayload = isNonNullObject(raw) && !Array.isArray(raw) && !raw.type && eventBlock.event
      ? { ...raw, type: eventBlock.event } : raw;
    if (isNonNullObject(parsedPayload)) input.onParsedPayload?.(parsedPayload);
    const { isFailureEvent, isCompletedEvent, isIncompleteEvent } = isNonNullObject(parsedPayload)
      ? completion.observe(parsedPayload, eventBlock)
      : classifyResponsesStreamEvent(eventBlock, parsedPayload);
    if (isFailureEvent) {
      fail(parsedPayload);
      return true;
    }
    if ((isCompletedEvent || isIncompleteEvent) && !completion.confirmed) {
      fail({ error: { message: completion.missing } }, true);
      return true;
    }

    if (isNonNullObject(parsedPayload)) {
      const events = adaptGemini ? adaptGemini(parsedPayload, completion.confirmed)
        : [openAiResponsesStream.normalizeEvent(parsedPayload, streamContext, input.modelName)];
      const usage = input.getUsage();
      let convertedLines = events.flatMap((event) => serializeConvertedResponsesEvents({
        state: responsesState, streamContext, event, usage,
      }));
      if (isIncompleteEvent) {
        convertedLines = preserveMeaningfulResponsesTerminalPayload(convertedLines, 'response.incomplete', parsedPayload);
      } else if (isCompletedEvent) {
        convertedLines = preserveMeaningfulResponsesTerminalPayload(convertedLines, 'response.completed', parsedPayload);
      }
      if (
        isCompletedEvent
        && shouldFailEmptyResponsesCompletion({
          payload: parsedPayload,
          hasOutput: hasMeaningfulAggregateOutput(responsesState),
          usage: input.getUsage(),
        })
      ) {
        fail({
          type: 'response.failed',
          error: {
            message: 'Upstream returned empty content',
          },
        });
        return true;
      }
      input.writeLines(convertedLines);
      if (isCompletedEvent || isIncompleteEvent) {
        closeOut();
        return true;
      }
      return false;
    }

    input.writeLines(serializeConvertedResponsesEvents({
      state: responsesState,
      streamContext,
      event: { contentDelta: eventBlock.data },
      usage: input.getUsage(),
    }));
    return false;
  };

  return {
    consumeUpstreamFinalPayload(payload: unknown, fallbackText: string, response?: ResponseSink): ResponsesProxyStreamResult {
      if (payload && typeof payload === 'object') {
        input.onParsedPayload?.(payload);
      }

      const payloadType = (isNonNullObject(payload) && typeof payload.type === 'string')
        ? payload.type
        : '';
      if (payloadType === 'error' || payloadType === 'response.failed' || (isNonNullObject(payload) && (payload.error || payload.status === 'failed'))) {
        fail(payload);
        response?.end();
        return terminalResult;
      }

      const serializedFinal = serializeResponsesUpstreamFinalAsStream({
        payload,
        modelName: input.modelName,
        fallbackText,
        usage: input.getUsage(),
      });
      const { normalizedFinal, streamPayload, isIncompletePayload, lines } = serializedFinal;
      streamContext.id = normalizedFinal.id;
      streamContext.model = normalizedFinal.model;
      streamContext.created = normalizedFinal.created;
      if (!isIncompletePayload && shouldFailEmptyResponsesCompletion({
        payload: { type: 'response.completed', response: streamPayload },
        hasOutput: hasMeaningfulAggregateOutput(responsesState),
        usage: input.getUsage(),
      })) {
        fail({
          type: 'response.failed',
          error: {
            message: 'Upstream returned empty content',
          },
        });
        response?.end();
        return terminalResult;
      }

      finalized = true;
      terminalResult = {
        status: 'completed',
        errorMessage: null,
      };
      input.writeLines(lines);
      response?.end();
      return terminalResult;
    },
    async run(reader: StreamReader | null | undefined, response: ResponseSink): Promise<ResponsesProxyStreamResult> {
      const lifecycle = createProxyStreamLifecycle<ParsedSseEvent>({
        reader,
        response,
        pullEvents: (buffer) => openAiResponsesStream.pullSseEvents(buffer),
        handleEvent: handleEventBlock,
        onEof: closeOut,
        hasConfirmedEnd: () => completion.confirmed,
        onReadError() {
          const lines = flushPendingResponsesText(responsesState, streamContext, input.getUsage());
          if (lines.length) input.writeLines(lines);
        },
      });
      await lifecycle.run();
      return terminalResult;
    },
  };
}
