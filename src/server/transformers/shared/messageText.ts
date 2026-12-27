import { isNonEmptyString, isNonNullObject, isRecord } from '../../shared/values.js';
import {
  consumeThinkTaggedText, createThinkTagParserState, extractInlineThinkTags, flushThinkTaggedText, type ThinkTagParserState,
} from './thinkTagParser.js';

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

function isMixedThought(item: Record<string, unknown>): boolean {
  return item.type === 'thinking_delta' || item.thought === true;
}

function reasoningPart(item: Record<string, unknown>, format: MessageTextFormat): string | undefined {
  if (format === 'openai-chat') {
    if (item.type !== 'reasoning' && item.type !== 'thinking') return undefined;
    if (typeof item.text === 'string') return item.text;
    return typeof item.reasoning === 'string' ? item.reasoning : undefined;
  }
  if (item.type === 'thinking' && typeof item.thinking === 'string') return item.thinking;
  if (isMixedThought(item) && typeof item.text === 'string') return item.text;
  return undefined;
}

export function readChatReasoning(message: unknown): string {
  if (!isRecord(message)) return '';
  if (typeof message.reasoning_content === 'string' && message.reasoning_content) return message.reasoning_content;
  if (typeof message.reasoning === 'string' && message.reasoning) return message.reasoning;
  if (!Array.isArray(message.reasoning_details)) return '';
  return message.reasoning_details.map((part) => isRecord(part) && typeof part.text === 'string' ? part.text : '').join('');
}

// 整包中的多个文本片段和流式增量共用一个解析器，只有整包在这里收尾。
export function extractTextAndReasoning(
  value: unknown,
  format: MessageTextFormat = 'mixed',
  stream?: ThinkTagParserState,
): { content: string; reasoning: string } {
  if (typeof value === 'string' && !stream) return extractInlineThinkTags(value);
  const state = stream ?? createThinkTagParserState();
  const parsed = extractParts(value, format, (text) => consumeThinkTaggedText(state, text));
  if (stream) return parsed;
  const tail = flushThinkTaggedText(state);
  return { content: parsed.content + tail.content, reasoning: parsed.reasoning + tail.reasoning };
}

function rawText(content: string) {
  return { content, reasoning: '' };
}

export function readRawMessageText(value: unknown, format: MessageTextFormat = 'mixed') {
  return extractParts(value, format, rawText);
}

// 分片已有独立推理字段时，只比较正文。嵌套的推理段也不能进入标签解析器。
export function readChatStreamContent(value: unknown, format: MessageTextFormat): string {
  if (typeof value === 'string') return value;
  return extractParts(value, format, rawText, true).content;
}

function isReasoningPart(part: Record<string, unknown>, format: MessageTextFormat): boolean {
  return part.type === 'reasoning' || part.type === 'thinking' || (format === 'mixed' && isMixedThought(part));
}

function extractParts(
  value: unknown,
  format: MessageTextFormat,
  parseText: (text: string) => { content: string; reasoning: string },
  contentOnly = false,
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
      const parsed = parseText(typeof item === 'string' ? item : readText(item, contentOnly));
      if (parsed.content) content.push(parsed.content);
      if (parsed.reasoning) reasoning.push(parsed.reasoning);
    }
    return { content: content.join(''), reasoning: reasoning.join('') };
  }
  if (!acceptsPart(value) || (contentOnly && isReasoningPart(value, format))) return { content: '', reasoning: '' };
  if (format === 'mixed' && Array.isArray(value.parts)) return extractParts(value.parts, format, parseText, contentOnly);
  const body = format === 'openai-chat' ? value.content ?? value : value;
  if (contentOnly && Array.isArray(body)) return extractParts(body, format, parseText, contentOnly);
  const parsed = parseText(readText(body, contentOnly));
  if (contentOnly || (!value.reasoning_content && !value.reasoning && !value.thinking)) return parsed;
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

function readMixedPartText(part: unknown, contentOnly: boolean): string {
  if (typeof part === 'string') return part;
  if (!isNonNullObject(part) || (contentOnly && isReasoningPart(part, 'mixed'))) return '';

  if (typeof part.text === 'string') return part.text;
  if (typeof part.content === 'string') return part.content;
  if (typeof part.output_text === 'string') return part.output_text;
  if (typeof part.completion === 'string') return part.completion;
  if (typeof part.partial_json === 'string') return part.partial_json;

  if (Array.isArray(part.content)) {
    return part.content.map((item) => readMixedPartText(item, contentOnly)).join('');
  }

  if (isNonNullObject(part.delta)) {
    const fromDelta = readMixedPartText(part.delta, contentOnly);
    if (fromDelta) return fromDelta;
  }

  return '';
}

function readChatPartText(value: unknown, contentOnly: boolean): string {
  if (typeof value === 'string') return value;
  if (!isRecord(value) || (contentOnly && isReasoningPart(value, 'openai-chat'))) return '';

  if (typeof value.text === 'string') return value.text;
  if (typeof value.output_text === 'string') return value.output_text;
  if (typeof value.content === 'string') return value.content;
  if (typeof value.reasoning_content === 'string') return value.reasoning_content;
  if (typeof value.reasoning === 'string') return value.reasoning;

  if (Array.isArray(value.content)) {
    return value.content.map((item) => readChatPartText(item, contentOnly)).join('');
  }

  if (Array.isArray(value.parts)) {
    return value.parts.map((item) => readChatPartText(item, contentOnly)).join('');
  }

  return '';
}
