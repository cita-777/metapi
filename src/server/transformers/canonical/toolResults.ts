import { asTrimmedString, cloneJsonValue, isRecord } from '../../shared/values.js';
import type { CanonicalToolResultPart } from './types.js';

const MESSAGES_BLOCKS = new Set([
  'tool_reference', 'text', 'input_text', 'output_text', 'image', 'image_url', 'input_image', 'document', 'file', 'input_file',
]);
const CHAT_BLOCKS = new Set([
  ...MESSAGES_BLOCKS, 'input_audio', 'audio', 'reasoning', 'thinking', 'redacted_reasoning', 'summary_text', 'reasoning_text',
]);

export function isToolResultBlockType(type: unknown, protocol: 'chat' | 'messages') {
  return (protocol === 'messages' ? MESSAGES_BLOCKS : CHAT_BLOCKS).has(asTrimmedString(type).toLowerCase());
}

// Chat 和 Responses 只传可见文本。进程内用冻结对象的身份区分代理标记和内容相同的用户文本。
const ERROR_MARKER = Object.freeze({ type: 'text', text: '[tool_result is_error=true]\n' });
const RESPONSES_ERROR_MARKER = Object.freeze({ ...ERROR_MARKER, type: 'input_text' });

export function convertToolErrorMarker(block: unknown, target: 'chat' | 'responses') {
  if (block !== ERROR_MARKER && block !== RESPONSES_ERROR_MARKER) return null;
  return target === 'chat' ? ERROR_MARKER : RESPONSES_ERROR_MARKER;
}

export function cloneChatContentBlock(block: Record<string, unknown>) {
  return convertToolErrorMarker(block, 'chat') ?? cloneJsonValue(block);
}

export function toChatToolResult(part: CanonicalToolResultPart) {
  const content = part.resultContent ?? part.resultText ?? JSON.stringify(part.resultJson ?? '');
  if (!part.isError) return content;
  return [
    ERROR_MARKER,
    ...(Array.isArray(content) ? content : [{ type: 'text', text: content }]),
  ];
}

export function readChatToolResult(toolCallId: string, content: unknown): CanonicalToolResultPart {
  const part: CanonicalToolResultPart = { type: 'tool_result', toolCallId };
  if (Array.isArray(content)) {
    const isError = content[0] === ERROR_MARKER;
    if (isError) part.isError = true;
    if (isError && content.length === 1) part.resultText = '';
    else part.resultContent = isError ? content.slice(1) : content;
  } else if (isRecord(content)) {
    if (isToolResultBlockType(content.type, 'chat')) part.resultContent = [content];
    else part.resultJson = content;
  } else {
    part.resultText = content == null ? '' : typeof content === 'string' ? content : JSON.stringify(content);
  }
  return part;
}
