import type { ProxyTestMultipartFile, ProxyTestRequestEnvelope } from '../api.js';

export type PlaygroundProtocol = 'openai' | 'responses' | 'claude' | 'gemini';

export type ConversationOptions = {
  model: string;
  system: string;
  // 没填的参数不发送。零是有效输入。
  temperature?: number;
  topP?: number;
  maxTokens?: number;
  frequencyPenalty?: number;
  presencePenalty?: number;
  seed?: number;
  protocol: PlaygroundProtocol;
  stream: boolean;
  downstreamKeyId?: number;
  forcedChannelId?: number;
};

export type ConversationUploadedFile = {
  fileId?: string | null;
  filename?: string | null;
  mimeType?: string | null;
  data?: string | null;
};

type Turn = {
  role: 'user' | 'assistant';
  text: string;
  files?: readonly ConversationUploadedFile[];
};

export function buildFileUploadRequestEnvelope(
  file: Omit<ProxyTestMultipartFile, 'field'>,
): ProxyTestRequestEnvelope {
  return {
    method: 'POST',
    path: '/v1/files',
    requestKind: 'multipart',
    stream: false,
    jobMode: false,
    rawMode: false,
    multipartFields: { purpose: 'assistants' },
    multipartFiles: [{ field: 'file', ...file }],
  };
}

function attachment(protocol: PlaygroundProtocol, file: ConversationUploadedFile) {
  const id = file.fileId?.trim();
  const filename = file.filename?.trim();
  const data = file.data?.trim();
  const mimeType = file.mimeType?.trim();
  // Chat 和 Responses 优先引用已上传的文件。只有 Chat 的内联数据需要去掉 data URL 头。
  if (protocol === 'responses') {
    if (!id && !data && !filename) return null;
    return {
      type: 'input_file',
      ...(id ? { file_id: id } : data ? { file_data: data } : {}),
      ...(filename ? { filename } : {}),
    };
  }

  const inline = data && /^data:([^;,]+)?;base64,(.+)$/i.exec(data);
  const mediaType = mimeType || (inline ? inline[1] || 'application/octet-stream' : undefined);
  if (protocol === 'openai') {
    if (!id && !data && !filename && !mimeType) return null;
    return {
      type: 'file',
      file: {
        ...(id ? { file_id: id } : data ? { file_data: inline ? inline[2] : data } : {}),
        ...(filename ? { filename } : {}),
        ...(mediaType ? { mime_type: mediaType } : {}),
      },
    };
  }

  if (protocol === 'gemini' && !data && id) {
    return { fileData: { fileUri: id, ...(mimeType ? { mimeType } : {}) } };
  }
  if (!inline || !mediaType) return null;
  if (protocol === 'gemini') return { inlineData: { mimeType: mediaType, data: inline[2] } };
  const source = { type: 'base64', media_type: mediaType, data: inline[2] };
  return mediaType.toLowerCase().startsWith('image/')
    ? { type: 'image', source }
    : { type: 'document', source, ...(filename ? { title: filename } : {}) };
}

function messageParts(protocol: PlaygroundProtocol, turn: Turn) {
  const parts: object[] = [];
  for (const file of turn.files ?? []) {
    const part = attachment(protocol, file);
    if (part) parts.push(part);
  }
  if (turn.text.trim() && (protocol !== 'openai' || parts.length)) {
    const type = turn.role === 'assistant' ? 'output_text' : 'input_text';
    if (protocol === 'gemini') parts.unshift({ text: turn.text });
    else parts.unshift({ type: protocol === 'responses' ? type : 'text', text: turn.text });
  }
  return parts;
}

function numberField(name: string, value?: number) {
  return Number.isFinite(value) ? { [name]: value } : {};
}

function conversationBody(options: ConversationOptions, turns: readonly Turn[]) {
  const { protocol, model, stream, maxTokens, seed } = options;
  const system = options.system.trim();
  const sampling = {
    ...numberField('temperature', options.temperature),
    ...numberField(protocol === 'gemini' ? 'topP' : 'top_p', options.topP),
  };
  if (protocol === 'gemini') {
    const generationConfig = {
      ...sampling,
      ...numberField('maxOutputTokens', maxTokens),
      ...numberField('seed', seed),
    };
    const contents = turns.map(turn => ({
      role: turn.role === 'assistant' ? 'model' : 'user',
      parts: messageParts(protocol, turn),
    })).filter(message => message.parts.length > 0);
    return {
      contents,
      ...(system ? { systemInstruction: { parts: [{ text: system }] } } : {}),
      ...(Object.keys(generationConfig).length ? { generationConfig } : {}),
    };
  }

  const messages = turns.map(turn => {
    const parts = messageParts(protocol, turn);
    return { role: turn.role, content: parts.length ? parts : turn.text };
  });
  if (protocol === 'claude') {
    return {
      model, stream, messages, max_tokens: maxTokens ?? 4096,
      ...(system ? { system } : {}),
      ...sampling,
    };
  }
  if (protocol === 'responses') {
    const [first] = turns;
    const singleText = turns.length === 1 && first?.role === 'user' && !first.files?.length;
    return {
      model, input: singleText ? first.text : messages, stream,
      ...(system ? { instructions: system } : {}),
      ...sampling,
      ...numberField('max_output_tokens', maxTokens),
      ...numberField('seed', seed),
    };
  }
  return {
    model,
    messages: system ? [{ role: 'system', content: system }, ...messages] : messages,
    stream,
    ...sampling,
    ...numberField('max_tokens', maxTokens),
    ...numberField('frequency_penalty', options.frequencyPenalty),
    ...numberField('presence_penalty', options.presencePenalty),
    ...numberField('seed', seed),
    ...(stream ? { stream_options: { include_usage: true } } : {}),
  };
}

function conversationPath({ protocol, model, stream }: ConversationOptions) {
  switch (protocol) {
    case 'openai': return '/v1/chat/completions';
    case 'responses': return '/v1/responses';
    case 'claude': return '/v1/messages';
    case 'gemini': {
      const action = stream ? 'streamGenerateContent?alt=sse' : 'generateContent';
      return `/v1beta/models/${encodeURIComponent(model)}:${action}`;
    }
  }
}

export function buildConversationRequest(
  options: ConversationOptions, turns: readonly Turn[],
): ProxyTestRequestEnvelope {
  return {
    method: 'POST',
    path: conversationPath(options),
    requestKind: 'json',
    stream: options.stream,
    jobMode: false,
    rawMode: false,
    jsonBody: conversationBody(options, turns),
    ...(options.downstreamKeyId ? { downstreamKeyId: options.downstreamKeyId } : {}),
    ...(options.forcedChannelId ? { forcedChannelId: options.forcedChannelId } : {}),
  };
}
