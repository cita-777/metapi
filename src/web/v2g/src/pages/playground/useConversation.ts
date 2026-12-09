import { useEffect, useRef, useState } from 'react';
import { api, type ProxyTestRequestEnvelope } from '../../../../api';
import { getAuthSession, isCurrentAuthSession } from '../../../../authSession';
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
  files?: ConversationUploadedFile[];
  status?: 'complete' | 'stopped' | 'error';
}
export type ConversationOptions = {
  model: string;
  system: string;
  temperature: number;
  topP: number;
  maxTokens: number;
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

export function buildConversationEnvelope(
  options: ConversationOptions,
  messages: Message[],
): ProxyTestRequestEnvelope {
  const envelope = buildConversationRequestEnvelope(
    messages.map((message) => ({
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
      temperature: options.temperature,
      top_p: options.topP,
      max_tokens: options.maxTokens,
      stream: options.stream,
      frequency_penalty: options.frequencyPenalty ?? 0,
      presence_penalty: options.presencePenalty ?? 0,
      seed: options.seed ?? null,
    },
    {
      temperature: true,
      top_p: true,
      max_tokens: true,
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
  return list(value)
    .map((part) => {
      const text = record(part).text;
      return typeof text === 'string' ? text : '';
    })
    .join('');
}

export function decodeConversationEvent(value: unknown): {
  text: string;
  usage?: ConversationUsage;
  error?: string;
} {
  const event = record(value);
  if (event.error) {
    const error = record(event.error);
    return {
      text: '',
      error:
        typeof error.message === 'string'
          ? error.message
          : typeof event.error === 'string'
            ? event.error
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
  const outputText = list(event.output)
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
  if (!Object.keys(usage).length) return { text };
  return {
    text,
    usage: {
      input: numeric(usage.prompt_tokens ?? usage.input_tokens ?? usage.promptTokenCount),
      output: numeric(usage.completion_tokens ?? usage.output_tokens ?? usage.candidatesTokenCount),
      total: numeric(usage.total_tokens ?? usage.totalTokenCount),
    },
  };
}

export function useConversation() {
  const [messages, setMessages] = useState<Message[]>([]);
  const history = useRef<Message[]>([]);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState('');
  const [usage, setUsage] = useState<ConversationUsage | null>(null);
  const active = useRef<{ controller: AbortController; stopped: boolean; discard: boolean } | null>(
    null,
  );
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
  const start = async (
    options: ConversationOptions,
    prompt: string,
    retry = false,
    attachments: ConversationUploadedFile[] = [],
  ) => {
    if (
      active.current ||
      (!prompt.trim() && !attachments.length && !retry) ||
      !options.model.trim()
    )
      return;
    const request = { controller: new AbortController(), stopped: false, discard: false };
    active.current = request;
    const session = getAuthSession();
    const historyBefore = retry
      ? history.current.slice(
          0,
          Math.max(0, history.current.map((message) => message.role).lastIndexOf('user')),
        )
      : history.current;
    const previousUser = history.current.filter((message) => message.role === 'user').at(-1);
    const user: Message = {
      id: crypto.randomUUID(),
      role: 'user',
      text: prompt,
      files: (retry ? previousUser?.files : attachments)?.map((file) => ({ ...file })),
    };
    const assistant: Message = { id: crypto.randomUUID(), role: 'assistant', text: '' };
    const submitted = [...historyBefore, user];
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
      if (!event.text) return;
      history.current = history.current.map((message) =>
        message.id === assistant.id ? { ...message, text: message.text + event.text } : message,
      );
      setMessages(history.current);
    };
    try {
      const capability = resolveConversationFileCapability(options.protocol);
      for (const message of submitted) {
        for (const file of message.files ?? []) {
          if (!isConversationUploadedFileSupported(capability, file))
            throw new Error(`当前协议不支持附件：${file.filename ?? file.mimeType}`);
          if (file.fileId || !file.data) continue;
          const uploaded: { id: string } = await api.proxyTest(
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
          file.fileId = uploaded.id;
        }
      }
      const envelope = buildConversationEnvelope(options, submitted);
      if (options.stream)
        await api.consumeProxyTestEvents(envelope, {
          signal: request.controller.signal,
          onEvent: append,
        });
      if (!options.stream)
        append(await api.proxyTest(envelope, { signal: request.controller.signal, timeoutMs: 0 }));
      if (valid())
        history.current = history.current.map((message) =>
          message.id === assistant.id ? { ...message, status: 'complete' } : message,
        );
    } catch (failure) {
      if (valid()) {
        history.current = history.current.map((message) =>
          message.id === assistant.id
            ? { ...message, status: request.stopped ? 'stopped' : 'error' }
            : message,
        );
        if (!request.stopped) setError(failure instanceof Error ? failure.message : '请求失败');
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
  return {
    messages,
    running,
    error,
    usage,
    start,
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
