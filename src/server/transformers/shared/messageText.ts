import { isNonEmptyString, isNonNullObject, isRecord } from '../../shared/values.js';
import { extractInlineThinkTags } from './thinkTagParser.js';

export function joinNonEmpty(parts: string[]): string {
  return parts
    .map((part) => part.trim())
    .filter((part) => part.length > 0)
    .join('\n\n');
}

// Chat 的拒答和音频可以独立于 content 返回。音频标识和过期时间本身不代表输出。
export function hasChatRefusalOrAudio(message: unknown): boolean {
  if (!isRecord(message)) return false;
  if (isNonEmptyString(message.refusal)) return true;
  const audio = message.audio;
  return isRecord(audio) && (isNonEmptyString(audio.data) || isNonEmptyString(audio.transcript));
}

export type MessageTextFormat = 'mixed' | 'openai-chat';

function reasoningPart(item: Record<string, unknown>, format: MessageTextFormat): string | undefined {
  if (format === 'openai-chat') {
    if (item.type !== 'reasoning' && item.type !== 'thinking') return undefined;
    if (typeof item.text === 'string') return item.text;
    return typeof item.reasoning === 'string' ? item.reasoning : undefined;
  }
  if (item.type === 'thinking' && typeof item.thinking === 'string') return item.thinking;
  if ((item.type === 'thinking_delta' || item.thought === true) && typeof item.text === 'string') return item.text;
  return undefined;
}

export function extractTextAndReasoning(
  value: unknown,
  format: MessageTextFormat = 'mixed',
  parseText = extractInlineThinkTags,
): { content: string; reasoning: string } {
  if (typeof value === 'string') return parseText(value);
  const acceptsPart = format === 'openai-chat' ? isRecord : isNonNullObject;
  const readText = format === 'openai-chat' ? readChatPartText : readMixedPartText;
  if (Array.isArray(value)) {
    const content: string[] = [];
    const reasoning: string[] = [];
    for (const item of value) {
      if (acceptsPart(item)) {
        const part = reasoningPart(item, format);
        if (part !== undefined) {
          reasoning.push(part);
          continue;
        }
      } else if (typeof item !== 'string') {
        continue;
      }
      const parsed = parseText(typeof item === 'string' ? item : readText(item));
      if (parsed.content) content.push(parsed.content);
      if (parsed.reasoning) reasoning.push(parsed.reasoning);
    }
    return { content: content.join(''), reasoning: reasoning.join('') };
  }
  if (!acceptsPart(value)) return { content: '', reasoning: '' };
  if (format === 'mixed' && Array.isArray(value.parts)) return extractTextAndReasoning(value.parts, format, parseText);
  const parsed = parseText(readText(format === 'openai-chat' ? value.content ?? value : value));
  return {
    content: parsed.content,
    reasoning: joinNonEmpty([
      typeof value.reasoning_content === 'string' ? value.reasoning_content : '',
      typeof value.reasoning === 'string' ? value.reasoning : '',
      format === 'mixed' && typeof value.thinking === 'string' ? value.thinking : '',
      parsed.reasoning,
    ]),
  };
}

function readMixedPartText(part: unknown): string {
  if (typeof part === 'string') return part;
  if (!isNonNullObject(part)) return '';

  if (typeof part.text === 'string') return part.text;
  if (typeof part.content === 'string') return part.content;
  if (typeof part.output_text === 'string') return part.output_text;
  if (typeof part.completion === 'string') return part.completion;
  if (typeof part.partial_json === 'string') return part.partial_json;

  if (Array.isArray(part.content)) {
    return part.content.map((item) => readMixedPartText(item)).join('');
  }

  if (isNonNullObject(part.delta)) {
    const fromDelta = readMixedPartText(part.delta);
    if (fromDelta) return fromDelta;
  }

  return '';
}

function readChatPartText(value: unknown): string {
  if (typeof value === 'string') return value;
  if (!isRecord(value)) return '';

  if (typeof value.text === 'string') return value.text;
  if (typeof value.output_text === 'string') return value.output_text;
  if (typeof value.content === 'string') return value.content;
  if (typeof value.reasoning_content === 'string') return value.reasoning_content;
  if (typeof value.reasoning === 'string') return value.reasoning;

  if (Array.isArray(value.content)) {
    return value.content.map((item) => readChatPartText(item)).join('');
  }

  if (Array.isArray(value.parts)) {
    return value.parts.map((item) => readChatPartText(item)).join('');
  }

  return '';
}
