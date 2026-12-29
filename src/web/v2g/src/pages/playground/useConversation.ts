import { useEffect, useRef, useState } from 'react';
import { api, type ProxyTestRequestEnvelope } from '../../../../api';
import { getAuthSession, isCurrentAuthSession } from '../../../../authSession';
import { createUuid } from '../../../../browser';
import {
  buildConversationRequestEnvelope,
  buildFileUploadRequestEnvelope,
  DEFAULT_INPUTS,
  createConversationInputFilePart,
  type ConversationUploadedFile,
} from '../../../../domain/modelTesterSession';
import {
  resolveConversationFileCapability,
  isConversationUploadedFileSupported,
} from '../../../../domain/conversationFileCapabilities';
import { invalidateDomains } from '@/app/domainResources';

export interface Message {
  id: string;
  role: 'user' | 'assistant';
  text: string;
  /** 推理模型给出的思考过程，只展示，不带进下一次请求。 */
  reasoning?: string;
  /** 回复用的模型。换模型继续聊时，才分得清哪一段是谁说的。 */
  model?: string;
  files?: Attachment[];
  status?: 'complete' | 'stopped' | 'error';
  /** 没有完成的原因，和这条回复放在一起。 */
  error?: string;
}
/** 上传后的文件只有上传时用的那把密钥能读，换了密钥要重新上传。 */
type Attachment = ConversationUploadedFile & { uploadedWith?: number | null };
export type ConversationOptions = {
  model: string;
  system: string;
  /** 数值不填就不随请求发送：有些模型不接受这些参数。 */
  temperature?: number;
  topP?: number;
  maxTokens?: number;
  frequencyPenalty?: number;
  presencePenalty?: number;
  seed?: number;
  protocol: 'openai' | 'responses' | 'claude' | 'gemini';
  stream: boolean;
  downstreamKeyId?: number;
  forcedChannelId?: number;
};
export type ConversationUsage = {
  input: number | null;
  output: number | null;
  total: number | null;
};

/** 有的模型把思考过程放在正文开头的 think 标签里，分出来单独显示。还没输出完时标签没有闭合。 */
export function splitThinking(text: string): {
  text: string;
  reasoning: string;
} {
  const match = /^\s*<think>([\s\S]*?)(?:<\/think>|$)/.exec(text);
  if (!match) return { text, reasoning: '' };
  return {
    text: text.slice(match[0].length).trimStart(),
    reasoning: match[1]!.trim(),
  };
}

export function buildConversationEnvelope(
  options: ConversationOptions,
  messages: Message[],
): ProxyTestRequestEnvelope {
  const history = messages.map((message) =>
    message.role === 'user' ? message : { ...message, text: splitThinking(message.text).text },
  );
  const envelope = buildConversationRequestEnvelope(
    // 失败或停止时留下的空回复不再发出去，部分上游会因此拒绝后面的整段对话。
    history
      .filter((message) => message.role === 'user' || message.text)
      .map((message) => ({
        id: message.id,
        role: message.role,
        content: message.text,
        createAt: 0,
        parts: message.files?.map(createConversationInputFilePart),
      })),
    {
      ...DEFAULT_INPUTS,
      protocol: options.protocol,
      targetFormat: options.protocol,
      model: options.model,
      systemPrompt: options.system,
      temperature: options.temperature ?? DEFAULT_INPUTS.temperature,
      top_p: options.topP ?? DEFAULT_INPUTS.top_p,
      max_tokens: options.maxTokens ?? DEFAULT_INPUTS.max_tokens,
      stream: options.stream,
      frequency_penalty: options.frequencyPenalty ?? 0,
      presence_penalty: options.presencePenalty ?? 0,
      seed: options.seed ?? null,
    },
    {
      temperature: options.temperature !== undefined,
      top_p: options.topP !== undefined,
      max_tokens: options.maxTokens !== undefined,
      frequency_penalty: options.frequencyPenalty !== undefined,
      presence_penalty: options.presencePenalty !== undefined,
      seed: options.seed !== undefined,
    },
  );
  return {
    ...envelope,
    jobMode: false,
    ...(options.protocol === 'gemini' && options.stream
      ? {
          path: `/v1beta/models/${encodeURIComponent(options.model)}:streamGenerateContent?alt=sse`,
        }
      : {}),
    ...(options.protocol === 'openai' && options.stream
      ? {
          jsonBody: {
            ...(envelope.jsonBody as Record<string, unknown>),
            stream_options: { include_usage: true },
          },
        }
      : {}),
    ...(options.downstreamKeyId ? { downstreamKeyId: options.downstreamKeyId } : {}),
    ...(options.forcedChannelId ? { forcedChannelId: options.forcedChannelId } : {}),
  };
}

function record(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}
function list(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}
function numeric(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}
function contentText(value: unknown): string {
  if (typeof value === 'string') return value;
  return (
    list(value)
      .map(record)
      // Gemini 的思考过程和正文放在同一个数组里。
      .map((part) => (part.thought !== true && typeof part.text === 'string' ? part.text : ''))
      .join('')
  );
}
/** Claude 的 thinking、Gemini 的 thought，以及 Responses 的 reasoning 摘要。 */
function thinkingText(value: unknown): string {
  return list(value)
    .map(record)
    .map((part) =>
      part.type === 'thinking'
        ? part.thinking
        : part.thought === true
          ? part.text
          : part.type === 'reasoning'
            ? contentText(part.summary)
            : '',
    )
    .filter((text) => typeof text === 'string')
    .join('');
}

export function decodeConversationEvent(value: unknown): {
  text: string;
  reasoning?: string;
  usage?: ConversationUsage;
  error?: string;
} {
  const event = record(value);
  // Responses 失败时原因在 response.error 里，流中断时是一个 type 为 error 的事件。
  const failure =
    event.error || record(event.response).error || (event.type === 'error' ? event : null);
  if (failure) {
    const error = record(failure);
    return {
      text: '',
      error:
        typeof error.message === 'string'
          ? error.message
          : typeof failure === 'string'
            ? failure
            : '上游返回错误',
    };
  }
  const choice = record(list(event.choices)[0]);
  const delta = record(choice.delta);
  const message = record(choice.message);
  const anthropicDelta = record(event.delta);
  const anthropicMessage = record(event.message);
  const candidate = record(list(event.candidates)[0]);
  const usage = record(
    event.usage ?? anthropicMessage.usage ?? event.usageMetadata ?? record(event.response).usage,
  );
  const responseText =
    event.type === 'response.output_text.delta' && typeof event.delta === 'string'
      ? event.delta
      : undefined;
  const reasoning = [
    /^response\.reasoning(_summary)?_text\.delta$/.test(String(event.type)) ? event.delta : '',
    delta.reasoning_content ?? delta.reasoning,
    message.reasoning_content ?? message.reasoning,
    anthropicDelta.thinking,
    thinkingText(event.content),
    thinkingText(record(candidate.content).parts),
    thinkingText(event.output),
  ]
    .filter((text) => typeof text === 'string')
    .join('');
  const thought = reasoning ? { reasoning } : {};
  const outputText = list(event.output)
    .filter((item) => record(item).type !== 'reasoning')
    .flatMap((item) => list(record(item).content))
    .map((part) => contentText([part]))
    .join('');
  const text =
    responseText ??
    (contentText(
      delta.content ??
        message.content ??
        anthropicDelta.text ??
        event.content ??
        record(candidate.content).parts,
    ) ||
      outputText);
  if (!Object.keys(usage).length) return { text, ...thought };
  return {
    text,
    ...thought,
    usage: {
      input: numeric(usage.prompt_tokens ?? usage.input_tokens ?? usage.promptTokenCount),
      output: numeric(usage.completion_tokens ?? usage.output_tokens ?? usage.candidatesTokenCount),
      total: numeric(usage.total_tokens ?? usage.totalTokenCount),
    },
  };
}

/** 一条提问和它的回复占据的范围，没有这条提问时返回 null。 */
function turnRange(messages: readonly Message[], id: string): [number, number] | null {
  const start = messages.findIndex((message) => message.id === id && message.role === 'user');
  if (start < 0) return null;
  const next = messages.findIndex((message, index) => index > start && message.role === 'user');
  return [start, next < 0 ? messages.length : next];
}

export function useConversation(initial: readonly Message[] = []) {
  const [messages, setMessages] = useState<Message[]>([...initial]);
  const history = useRef<Message[]>(messages);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState('');
  const [usage, setUsage] = useState<ConversationUsage | null>(null);
  const active = useRef<{
    controller: AbortController;
    stopped: boolean;
    discard: boolean;
  } | null>(null);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      if (active.current) {
        active.current.discard = true;
        active.current.controller.abort();
      }
    };
  }, []);
  /** 把 before 之后的内容换成新的提问，并请求回复。 */
  const ask = async (
    options: ConversationOptions,
    prompt: string,
    before: readonly Message[],
    files: readonly Attachment[],
  ) => {
    if (active.current || !options.model.trim()) return;
    const request = {
      controller: new AbortController(),
      stopped: false,
      discard: false,
    };
    active.current = request;
    const session = getAuthSession();
    const user: Message = {
      id: createUuid(),
      role: 'user',
      text: prompt,
      files: files.map((file) => ({ ...file })),
    };
    const assistant: Message = {
      id: createUuid(),
      role: 'assistant',
      text: '',
      model: options.model,
    };
    const submitted = [...before, user];
    history.current = [...submitted, assistant];
    setMessages(history.current);
    setRunning(true);
    setError('');
    setUsage(null);
    const valid = () =>
      mounted.current &&
      active.current === request &&
      !request.discard &&
      isCurrentAuthSession(session);
    const append = (value: unknown) => {
      const event = decodeConversationEvent(value);
      if (event.error) throw new Error(event.error);
      if (!valid()) return;
      if (event.usage)
        setUsage((previous) => ({
          input: event.usage?.input ?? previous?.input ?? null,
          output: event.usage?.output ?? previous?.output ?? null,
          total: event.usage?.total ?? previous?.total ?? null,
        }));
      if (!event.text && !event.reasoning) return;
      history.current = history.current.map((message) =>
        message.id === assistant.id
          ? {
              ...message,
              text: message.text + event.text,
              ...(event.reasoning
                ? { reasoning: (message.reasoning ?? '') + event.reasoning }
                : {}),
            }
          : message,
      );
      setMessages(history.current);
    };
    try {
      const capability = resolveConversationFileCapability(options.protocol);
      for (const message of submitted) {
        for (const file of message.files ?? []) {
          if (!isConversationUploadedFileSupported(capability, file))
            throw new Error(`当前协议不支持附件：${file.filename ?? file.mimeType}`);
          const owner = options.downstreamKeyId ?? null;
          if (!file.data || (file.fileId && file.uploadedWith === owner)) continue;
          const uploaded = await api.playground.run(
            {
              ...buildFileUploadRequestEnvelope({
                name: file.filename ?? 'upload.bin',
                mimeType: file.mimeType ?? 'application/octet-stream',
                dataUrl: file.data,
              }),
              ...(options.downstreamKeyId ? { downstreamKeyId: options.downstreamKeyId } : {}),
            },
            { signal: request.controller.signal },
          );
          const id = record(uploaded.result).id;
          if (uploaded.status !== 'succeeded' || typeof id !== 'string' || !id) throw new Error('上传失败');
          file.fileId = id;
          file.uploadedWith = owner;
        }
      }
      const envelope = buildConversationEnvelope(options, submitted);
      if (options.stream)
        await api.playground.stream(envelope, {
          signal: request.controller.signal,
          onEvent: append,
        });
      if (!options.stream) {
        const response = await api.playground.run(envelope, { signal: request.controller.signal, timeoutMs: 0 });
        append(response.result);
        if (response.status === 'incomplete') throw new Error('上游返回的内容不完整');
      }
      if (valid())
        history.current = history.current.map((message) =>
          message.id === assistant.id ? { ...message, status: 'complete' } : message,
        );
    } catch (failure) {
      if (valid()) {
        const reason = failure instanceof Error ? failure.message : '请求失败';
        history.current = history.current.map((message) =>
          message.id === assistant.id
            ? {
                ...message,
                ...(request.stopped
                  ? { status: 'stopped' as const }
                  : { status: 'error' as const, error: reason }),
              }
            : message,
        );
        if (!request.stopped) setError(reason);
      }
    } finally {
      if (valid()) {
        setMessages(history.current);
        setRunning(false);
      }
      if (active.current === request) active.current = null;
      invalidateDomains(['usage', 'downstreamKeys', 'routes'], session);
    }
  };
  const start = async (
    options: ConversationOptions,
    prompt: string,
    retry = false,
    attachments: ConversationUploadedFile[] = [],
  ) => {
    const last = history.current.map((message) => message.role).lastIndexOf('user');
    if (retry && last >= 0)
      return ask(
        options,
        prompt,
        history.current.slice(0, last),
        history.current[last]!.files ?? [],
      );
    if (!prompt.trim() && !attachments.length) return;
    return ask(options, prompt, history.current, attachments);
  };
  /** 改写一条提问再发送，后面的对话跟着重来。 */
  const resend = async (options: ConversationOptions, id: string, prompt: string) => {
    const range = turnRange(history.current, id);
    if (!range) return;
    const files = history.current[range[0]]!.files ?? [];
    if (!prompt.trim() && !files.length) return;
    return ask(options, prompt, history.current.slice(0, range[0]), files);
  };
  /** 去掉一条提问和它的回复，之后的请求不再带上它们。 */
  const remove = (id: string) => {
    const range = turnRange(history.current, id);
    if (active.current || !range) return;
    if (range[1] === history.current.length) setUsage(null);
    history.current = history.current.filter((_, index) => index < range[0] || index >= range[1]);
    setMessages(history.current);
  };
  return {
    messages,
    running,
    error,
    usage,
    start,
    resend,
    remove,
    stop: () => {
      if (active.current) {
        active.current.stopped = true;
        active.current.controller.abort();
      }
    },
    clear: () => {
      if (active.current) {
        active.current.discard = true;
        active.current.controller.abort();
      }
      active.current = null;
      history.current = [];
      setMessages([]);
      setRunning(false);
      setError('');
      setUsage(null);
    },
  };
}
