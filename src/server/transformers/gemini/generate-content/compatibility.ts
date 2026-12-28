import { asTrimmedString, isRecord, parseJsonSafe } from '../../../shared/values.js';
import { readGeminiFormat, toChatFormat } from '../../canonical/outputFormat.js';
import { toChatToolResult } from '../../canonical/toolResults.js';
import { toOpenAiChatFileBlock } from '../../shared/inputFile.js';
import {
  accumulateToolCallDelta, createStreamTransformContext, normalizeUpstreamStreamEvent, orderedContentBlocks, orderedStreamEvents, pullSseEventsWithDone,
  type NormalizedFinalResponse, type NormalizedStreamEvent,
} from '../../shared/normalized.js';
import { classifyResponsesStreamEvent, createProxyStreamLifecycle } from '../../shared/protocolLifecycle.js';
import { flushThinkTagDelta } from '../../shared/thinkTagParser.js';
import {
  applyOpenAiChatStreamEvent, createOpenAiChatAggregateState, finalizeOpenAiChatAggregate, hasIncompleteChatTool,
} from '../../openai/chat/aggregator.js';
import { extractReasoningMetadataFromGeminiRequest } from './convert.js';
import { selectGeminiRequestFields } from './inbound.js';
import { geminiGenerateContentStream as stream } from './streamBridge.js';

type GeminiRecord = Record<string, unknown>;

function parseJsonIfPossible(value: string): unknown {
  const trimmed = value.trim();
  if (!trimmed) return {};
  try {
    return JSON.parse(trimmed);
  } catch {
    return { raw: value };
  }
}

function buildDataUrl(part: GeminiRecord): string | null {
  const inlineData = isRecord(part.inlineData) ? part.inlineData : null;
  if (!inlineData) return null;
  const mimeType = asTrimmedString(inlineData.mime_type ?? inlineData.mimeType) || 'application/octet-stream';
  const data = asTrimmedString(inlineData.data);
  if (!data) return null;
  return `data:${mimeType};base64,${data}`;
}

function buildInlineData(
  part: GeminiRecord,
): { mimeType: string; data: string } | null {
  const inlineData = isRecord(part.inlineData) ? part.inlineData : null;
  if (!inlineData) return null;
  const mimeType = asTrimmedString(inlineData.mime_type ?? inlineData.mimeType) || 'application/octet-stream';
  const data = asTrimmedString(inlineData.data);
  if (!data) return null;
  return { mimeType, data };
}

function buildFileDataSource(
  part: GeminiRecord,
): { fileUri: string; mimeType: string | null } | null {
  const fileData = isRecord(part.fileData) ? part.fileData : null;
  if (!fileData) return null;
  const fileUri = asTrimmedString(fileData.fileUri ?? fileData.file_uri);
  if (!fileUri) return null;
  const mimeType = asTrimmedString(fileData.mimeType ?? fileData.mime_type) || null;
  return { fileUri, mimeType };
}

function toOpenAiBlockFromGeminiPart(part: GeminiRecord): Record<string, unknown> | null {
  const inlineData = buildInlineData(part);
  if (inlineData) {
    const normalizedMimeType = inlineData.mimeType.toLowerCase();
    if (normalizedMimeType.startsWith('image/')) {
      return {
        type: 'image_url',
        image_url: { url: buildDataUrl(part)! },
      };
    }

    return toOpenAiChatFileBlock({
      fileData: inlineData.data,
      mimeType: inlineData.mimeType,
    });
  }

  const fileData = buildFileDataSource(part);
  if (!fileData) return null;
  if (fileData.mimeType?.toLowerCase().startsWith('image/')) {
    return {
      type: 'image_url',
      image_url: { url: fileData.fileUri },
    };
  }

  return toOpenAiChatFileBlock({
    fileUrl: fileData.fileUri,
    mimeType: fileData.mimeType,
  });
}

function toOpenAiContent(contentParts: GeminiRecord[]): string | Array<Record<string, unknown>> {
  const blocks: Array<Record<string, unknown>> = [];
  let textContent = '';

  for (const part of contentParts) {
    if (typeof part.text === 'string' && part.text.length > 0) {
      if (part.thought === true) continue;
      textContent += part.text;
      continue;
    }

    const block = toOpenAiBlockFromGeminiPart(part);
    if (block) {
      if (textContent) blocks.push({ type: 'text', text: textContent });
      textContent = '';
      blocks.push(block);
    }
  }

  if (!blocks.length) return textContent;
  if (textContent) blocks.push({ type: 'text', text: textContent });
  return blocks;
}

function extractToolDeclarations(tools: unknown): Array<Record<string, unknown>> | undefined {
  if (!Array.isArray(tools)) return undefined;
  const next = tools.flatMap((tool) => {
    if (!isRecord(tool) || !Array.isArray(tool.functionDeclarations)) return [];
    return tool.functionDeclarations.flatMap((declaration) => {
      if (!isRecord(declaration)) return [];
      const name = asTrimmedString(declaration.name);
      if (!name) return [];
      return [{
        type: 'function',
        function: {
          name,
          ...(asTrimmedString(declaration.description)
            ? { description: asTrimmedString(declaration.description) }
            : {}),
          parameters: isRecord(declaration.parametersJsonSchema)
            ? declaration.parametersJsonSchema
            : (isRecord(declaration.parameters) ? declaration.parameters : { type: 'object', properties: {} }),
        },
      }];
    });
  });
  return next.length > 0 ? next : undefined;
}

function extractToolChoice(toolConfig: unknown): string | undefined {
  const functionCallingConfig = (
    isRecord(toolConfig) && isRecord(toolConfig.functionCallingConfig)
      ? toolConfig.functionCallingConfig
      : null
  );
  const mode = asTrimmedString(functionCallingConfig?.mode).toUpperCase();
  if (mode === 'NONE') return 'none';
  if (mode === 'ANY' || mode === 'VALIDATED') return 'required';
  if (mode === 'AUTO') return 'auto';
  return undefined;
}

function createGeminiToolIds(contents: unknown[]) {
  // 预留整段历史中的客户端 ID。已有显式结果的调用不参与按名称配对。
  const reserved = new Set<string>();
  const explicitResults = new Set<string>();
  for (const content of contents) {
    if (!isRecord(content) || !Array.isArray(content.parts)) continue;
    for (const part of content.parts) {
      if (!isRecord(part)) continue;
      const callId = isRecord(part.functionCall) && asTrimmedString(part.functionCall.id);
      if (callId) reserved.add(callId);
      const resultId = isRecord(part.functionResponse) && asTrimmedString(part.functionResponse.id);
      if (resultId) {
        reserved.add(resultId);
        explicitResults.add(resultId);
      }
    }
  }

  const next = { call: 0, tool: 0 };
  function allocate(prefix: 'call' | 'tool', preferred = ''): string {
    let id = preferred;
    while (!id || reserved.has(id)) id = `${prefix}_${next[prefix]++}`;
    reserved.add(id);
    return id;
  }

  const pending = new Map<string, { ids: string[]; head: number }>();
  return {
    call(name: string, clientId: unknown) {
      const id = asTrimmedString(clientId) || allocate('call');
      if (!explicitResults.has(id)) {
        const queue = pending.get(name) ?? { ids: [], head: 0 };
        queue.ids.push(id);
        pending.set(name, queue);
      }
      return id;
    },
    result(response: GeminiRecord, index: number) {
      const id = asTrimmedString(response.id);
      if (id) return id;
      const name = asTrimmedString(response.name);
      const queue = pending.get(name);
      // 孤立结果沿用原有名称或序号，避开已经占用的 ID。
      if (!queue) return allocate('tool', name || `tool_${index}`);
      const matched = queue.ids[queue.head++];
      if (queue.head === queue.ids.length) pending.delete(name);
      return matched;
    },
  };
}

function buildGeminiMessages(body: GeminiRecord): Array<Record<string, unknown>> {
  const messages: Array<Record<string, unknown>> = [];

  if (isRecord(body.systemInstruction) && Array.isArray(body.systemInstruction.parts)) {
    const content = toOpenAiContent(
      body.systemInstruction.parts.filter((part): part is GeminiRecord => isRecord(part)),
    );
    if (content.length > 0) {
      messages.push({
        role: 'system',
        content,
      });
    }
  }

  const contents = Array.isArray(body.contents) ? body.contents : [];
  const toolIds = createGeminiToolIds(contents);
  for (const contentItem of contents) {
    if (!isRecord(contentItem)) continue;
    const role = asTrimmedString(contentItem.role) === 'model' ? 'assistant' : 'user';
    const parts = Array.isArray(contentItem.parts)
      ? contentItem.parts.filter((part): part is GeminiRecord => isRecord(part))
      : [];

    // 先交付前一轮的所有结果，再保留同条消息里的图文或下一轮调用。
    let resultIndex = 0;
    for (const part of parts) {
      if (!isRecord(part.functionResponse)) continue;
      const toolCallId = toolIds.result(part.functionResponse, resultIndex++);
      const { response, parts: media } = part.functionResponse;
      const isError = isRecord(response) && response.error != null && response.error !== false;
      const text = isError && typeof response.error === 'string' && Object.keys(response).length === 1
        ? response.error : JSON.stringify(response ?? {});
      const blocks = Array.isArray(media)
        ? media.filter(isRecord).map(toOpenAiBlockFromGeminiPart).filter((block) => block !== null) : [];
      messages.push({
        role: 'tool',
        tool_call_id: toolCallId,
        content: toChatToolResult({
          type: 'tool_result', toolCallId, isError,
          resultContent: blocks.length ? [{ type: 'text', text }, ...blocks] : text,
        }),
      });
    }

    const toolCalls = parts
      .map((part) => {
        const functionCall = isRecord(part.functionCall) ? part.functionCall : null;
        const name = asTrimmedString(functionCall?.name);
        if (!functionCall || !name) return null;
        return {
          id: toolIds.call(name, functionCall.id),
          type: 'function',
          function: {
            name,
            arguments: JSON.stringify(functionCall.args ?? {}),
          },
        };
      })
      .filter((item): item is NonNullable<typeof item> => !!item);

    const openAiParts = parts.filter((part) => !part.functionCall && !part.functionResponse);
    const content = toOpenAiContent(openAiParts);
    if (content.length || toolCalls.length) {
      messages.push({ role, content, ...(toolCalls.length ? { tool_calls: toolCalls } : {}) });
    }
  }

  return messages;
}

export function buildOpenAiBodyFromGeminiRequest(input: {
  body: GeminiRecord;
  modelName: string;
  stream: boolean;
}): Record<string, unknown> {
  const body = selectGeminiRequestFields(input.body, 'compatible');
  const openAiBody: Record<string, unknown> = {
    model: input.modelName,
    stream: input.stream,
    messages: buildGeminiMessages(body),
  };

  const generationConfig = isRecord(body.generationConfig) ? body.generationConfig : null;
  const format = readGeminiFormat(generationConfig);
  if (format) openAiBody.response_format = toChatFormat(format);
  const maxTokens = Number(
    generationConfig?.maxOutputTokens
    ?? input.body.max_output_tokens
    ?? input.body.max_completion_tokens
    ?? input.body.max_tokens
    ?? 0,
  );
  if (Number.isFinite(maxTokens) && maxTokens > 0) {
    openAiBody.max_tokens = Math.trunc(maxTokens);
  }
  const temperature = Number(generationConfig?.temperature);
  if (Number.isFinite(temperature)) openAiBody.temperature = temperature;
  const topP = Number(generationConfig?.topP);
  if (Number.isFinite(topP)) openAiBody.top_p = topP;
  if (Array.isArray(generationConfig?.stopSequences) && generationConfig!.stopSequences.length > 0) {
    openAiBody.stop = generationConfig!.stopSequences;
  }

  const tools = extractToolDeclarations(body.tools);
  if (tools) {
    openAiBody.tools = tools;
  }
  const toolChoice = extractToolChoice(body.toolConfig);
  if (toolChoice) {
    openAiBody.tool_choice = toolChoice;
  }

  const reasoning = extractReasoningMetadataFromGeminiRequest({ ...input.body, ...body });
  if (reasoning) {
    openAiBody.reasoning = {
      effort: reasoning.reasoningEffort,
      budget_tokens: reasoning.reasoningBudget,
    };
    openAiBody.reasoning_effort = reasoning.reasoningEffort;
  }

  return openAiBody;
}

function mapFinishReason(finishReason: string): string {
  const normalized = finishReason.trim().toLowerCase();
  if (!normalized) return 'STOP';
  if (normalized === 'stop' || normalized === 'completed' || normalized === 'tool_calls') return 'STOP';
  if (normalized === 'length' || normalized === 'max_tokens' || normalized === 'max_output_tokens') return 'MAX_TOKENS';
  if (normalized === 'content_filter' || normalized === 'safety') return 'SAFETY';
  return normalized.toUpperCase().replace(/[^A-Z0-9_]+/g, '_');
}

type CompatibleUsage = {
  promptTokens?: number | null;
  completionTokens?: number | null;
  totalTokens?: number | null;
  reasoningTokens?: number;
  reportedCache?: { read?: number };
};

function buildUsageMetadata(usage?: CompatibleUsage): Record<string, number> | undefined {
  if (!usage) return undefined;
  const metadata: Record<string, number> = {};
  if (typeof usage.promptTokens === 'number' && Number.isFinite(usage.promptTokens)) {
    metadata.promptTokenCount = usage.promptTokens;
  }
  if (typeof usage.completionTokens === 'number' && Number.isFinite(usage.completionTokens)) {
    metadata.candidatesTokenCount = Math.max(0, usage.completionTokens - (usage.reasoningTokens ?? 0));
  }
  if (usage.reasoningTokens !== undefined) metadata.thoughtsTokenCount = usage.reasoningTokens;
  if (usage.reportedCache?.read !== undefined) metadata.cachedContentTokenCount = usage.reportedCache.read;
  if (typeof usage.totalTokens === 'number' && Number.isFinite(usage.totalTokens)) {
    metadata.totalTokenCount = usage.totalTokens;
  }
  return Object.keys(metadata).length > 0 ? metadata : undefined;
}

export function serializeNormalizedFinalToGemini(input: {
  normalized: NormalizedFinalResponse;
  partial?: boolean;
  omitEmptyArgs?: (index: number) => boolean;
  usage?: CompatibleUsage;
}): Record<string, unknown> {
  const parts: Array<Record<string, unknown>> = [];

  if (input.normalized.reasoningContent) {
    parts.push({
      text: input.normalized.reasoningContent,
      thought: true,
    });
  }
  for (const block of orderedContentBlocks(input.normalized)) {
    if (block.type !== 'tool') {
      parts.push({ text: block.text, ...(block.thought && { thought: true }) });
      continue;
    }
    const toolCall = input.normalized.toolCalls[block.index];
    parts.push({
      functionCall: {
        ...(toolCall.id ? { id: toolCall.id } : {}),
        name: toolCall.name,
        ...(toolCall.arguments.trim() || !input.omitEmptyArgs?.(block.index)
          ? { args: parseJsonIfPossible(toolCall.arguments) } : {}),
      },
    });
  }

  const response: Record<string, unknown> = {
    responseId: input.normalized.id,
    modelVersion: input.normalized.model,
    candidates: [
      {
        index: 0,
        content: {
          role: 'model',
          parts,
        },
        ...(!input.partial ? { finishReason: mapFinishReason(input.normalized.finishReason) } : {}),
      },
    ],
  };

  const usageMetadata = buildUsageMetadata(input.usage);
  if (usageMetadata) {
    response.usageMetadata = usageMetadata;
  }

  return response;
}

/** Messages 按块交付完整调用，其余兼容上游在末帧统一交付。 */
export async function streamCompatibleGemini(input: {
  model: string;
  reader: Parameters<typeof createProxyStreamLifecycle>[0]['reader'];
  onPayload(payload: unknown): void;
  usage(): Parameters<typeof serializeNormalizedFinalToGemini>[0]['usage'];
  write(payload: Record<string, unknown>): void;
  onReadError?(): void;
  onUpstreamError?(message: string): void;
}) {
  const context = createStreamTransformContext(input.model);
  const aggregate = createOpenAiChatAggregateState();
  const state = stream.createStreamState();
  let finished = false;
  // 按工具首次出现的位置排队。块正常关闭就立即发送，缺少关闭事件时后续正文不能越过它。
  const pendingBlocks: NormalizedStreamEvent[] = [];
  const deferred = new Set<number>();
  const writeDelta = (delta: NormalizedStreamEvent, messageBlock = false) => {
    for (const part of orderedStreamEvents(delta)) {
      if (part.openedToolIndex !== undefined || part.contentDelta || part.reasoningDelta) pendingBlocks.push(part);
      if (part.refusalDelta) pendingBlocks.push({ contentDelta: part.refusalDelta });
      if (messageBlock) continue;
      for (const tool of part.toolCallDeltas ?? []) {
        if (deferred.has(tool.index)) continue;
        deferred.add(tool.index);
        pendingBlocks.push({ openedToolIndex: tool.index });
      }
    }
    if (!pendingBlocks.length || context.messageToolInputs?.size || deferred.size) return;
    for (const block of pendingBlocks) {
      const toolCalls: NormalizedFinalResponse['toolCalls'] = [];
      if (block.openedToolIndex !== undefined) {
        const call = context.toolCalls[block.openedToolIndex];
        if (!call?.arguments || !isRecord(parseJsonSafe(call.arguments))) throw new Error('Incomplete upstream tool input');
        toolCalls.push({ id: call.id ?? '', name: call.name ?? '', arguments: call.arguments });
      }
      input.write(serializeNormalizedFinalToGemini({
        normalized: {
          id: context.id, model: context.model, created: context.created,
          content: block.contentDelta ?? '', reasoningContent: block.reasoningDelta ?? '',
          finishReason: '', toolCalls,
        },
        partial: true,
      }));
    }
    pendingBlocks.length = 0;
  };
  const flushPending = () => {
    const tail: NormalizedStreamEvent = {};
    if (flushThinkTagDelta(context.thinkTagParser, tail)) writeDelta(tail);
  };
  const finish = () => {
    flushPending();
    // 没有任何终止标记就断开时属于截断，不能伪造 STOP 让客户端以为已完成。
    if (!finished || hasIncompleteChatTool(aggregate, context)) throw new Error('Incomplete upstream stream');
    // 兼容 Chat 原有的单候选 [DONE]。多个下标必须分别收到结束原因。
    if (state.completion.candidates.size > 1) {
      const failure = stream.getStreamFailure(state);
      if (failure) throw new Error(failure);
    }
    const normalized = finalizeOpenAiChatAggregate(aggregate, {
      id: context.id, model: context.model, created: context.created,
      content: '', reasoningContent: '', toolCalls: [], finishReason: 'stop',
    });
    // 上游槽位可以稀疏且乱序。按首次出现的位置引用完整调用，不把原始下标当成数组位置。
    const slots: number[] = [];
    if (deferred.size) {
      normalized.contentBlocks = [];
      normalized.toolCalls = [];
      for (const block of pendingBlocks) {
        if (block.openedToolIndex !== undefined) {
          const call = context.toolCalls[block.openedToolIndex];
          slots.push(block.openedToolIndex);
          normalized.contentBlocks.push({ type: 'tool', index: normalized.toolCalls.length });
          normalized.toolCalls.push({ id: call.id ?? '', name: call.name ?? '', arguments: call.arguments ?? '' });
        }
        if (block.reasoningDelta) normalized.contentBlocks.push({ type: 'text', text: block.reasoningDelta, thought: true });
        if (block.contentDelta) normalized.contentBlocks.push({ type: 'text', text: block.contentDelta });
      }
    }
    input.write(serializeNormalizedFinalToGemini({
      normalized, usage: input.usage(),
      // Responses 的无参声明已由完成事件补齐，仍为空的函数没有声明参数。
      omitEmptyArgs: (index) => context.nextResponsesToolCallIndex > 0 && !context.responsesCustomTools?.[slots[index]],
    }));
  };
  await createProxyStreamLifecycle({
    reader: input.reader,
    response: { end() {} },
    pullEvents: pullSseEventsWithDone,
    onReadError(pending) {
      input.onReadError?.();
      flushPending();
      // 最后一帧可能已有完整用量，仅缺少分隔空行。只供计量，不再转换或发送。
      for (const { data } of pullSseEventsWithDone(pending + '\n\n').events) {
        const payload = parseJsonSafe(data);
        if (isRecord(payload)) input.onPayload(payload);
      }
    },
    handleEvent({ event, data }) {
      if (data === '[DONE]') {
        // 仅有用量或空流不能由 [DONE] 补出候选。
        finished ||= state.completion.candidates.size > 0;
        finish();
        return true;
      }
      let payload;
      try {
        payload = JSON.parse(data);
      } catch {
        // 与原生 Gemini SSE 解析一致，跳过无法解析的事件，不中断整条流。
        return false;
      }
      if (!payload || typeof payload !== 'object') return false;
      input.onPayload(payload);
      if (classifyResponsesStreamEvent({ event, data }, payload).isFailureEvent) {
        const message = payload.response?.error?.message || payload.error?.message || 'Upstream stream failed';
        flushPending();
        input.onUpstreamError?.(message);
        throw new Error(message);
      }
      if (Array.isArray(payload.choices)) {
        stream.observeCandidates(state.completion, payload.choices, 'finish_reason');
      }
      const type = asTrimmedString(payload.type) || event;
      const delta = normalizeUpstreamStreamEvent(payload.type ? payload : { ...payload, type }, context, input.model);
      for (const toolDelta of delta.toolCallDeltas ?? []) accumulateToolCallDelta(context, toolDelta);
      applyOpenAiChatStreamEvent(aggregate, {
        toolCallDeltas: type.startsWith('content_block_') ? undefined : delta.toolCallDeltas,
        ...(typeof delta.finishReason === 'string' && delta.finishReason.length > 0
          ? { finishReason: delta.finishReason }
          : {}),
      });
      finished ||= type === 'message_stop' || (type !== 'message_delta' && Boolean(delta.finishReason || delta.done));
      writeDelta(delta, type.startsWith('content_block_'));
    },
    onEof: finish,
  }).run();
}
