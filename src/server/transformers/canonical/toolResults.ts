import { isRecord } from '../../shared/values.js';
import type { CanonicalToolResultPart } from './types.js';

// Chat 和 Responses 没有布尔错误位。独立文本块避免修改工具原文，也不把普通结果里的 error 键当成状态。
const ERROR_MARKER = '[tool_result is_error=true]\n';

export function toChatToolResult(part: CanonicalToolResultPart) {
  const content = part.resultContent ?? part.resultText ?? JSON.stringify(part.resultJson ?? '');
  if (!part.isError) return content;
  return [
    { type: 'text', text: ERROR_MARKER },
    ...(Array.isArray(content) ? content : [{ type: 'text', text: content }]),
  ];
}

export function readChatToolResult(toolCallId: string, content: unknown): CanonicalToolResultPart {
  const part: CanonicalToolResultPart = { type: 'tool_result', toolCallId };
  if (Array.isArray(content)) {
    const first = content[0];
    const isError = isRecord(first) && first.type === 'text' && first.text === ERROR_MARKER;
    if (isError) part.isError = true;
    if (isError && content.length === 1) part.resultText = '';
    else part.resultContent = isError ? content.slice(1) : content;
  } else if (isRecord(content)) {
    if (typeof content.type === 'string') part.resultContent = [content];
    else part.resultJson = content;
  } else {
    part.resultText = content == null ? '' : typeof content === 'string' ? content : JSON.stringify(content);
  }
  return part;
}
