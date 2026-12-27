import { normalizePlatformAlias } from '../../../../shared/platformIdentity.js';
import { asTrimmedString, isNonNullObject } from '../../../shared/values.js';
export const CODEX_DEFAULT_INSTRUCTIONS = 'You are a helpful coding assistant.';

function extractTextValue(content: Record<string, unknown>): string {
  if (typeof content.text === 'string') return content.text;
  if (typeof content.content === 'string') return content.content;
  if (typeof content.output_text === 'string') return content.output_text;
  if (typeof content.input_text === 'string') return content.input_text;
  return '';
}

function isTextOnlyContentRecord(content: Record<string, unknown>): boolean {
  const blockType = asTrimmedString(content.type).toLowerCase();
  if (blockType === 'input_text' || blockType === 'output_text' || blockType === 'text') {
    return true;
  }
  const keys = Object.keys(content);
  return keys.length > 0 && keys.every((key) => (
    key === 'type'
    || key === 'text'
    || key === 'content'
    || key === 'output_text'
    || key === 'input_text'
  ));
}

function splitExtractedSystemContent(content: unknown): {
  extractedTexts: string[];
  remainingContent?: unknown;
} {
  if (typeof content === 'string') {
    const trimmed = content.trim();
    return trimmed ? { extractedTexts: [trimmed] } : { extractedTexts: [] };
  }

  if (Array.isArray(content)) {
    const extractedTexts: string[] = [];
    const remainingItems: unknown[] = [];

    for (const item of content) {
      if (typeof item === 'string') {
        const trimmed = item.trim();
        if (trimmed) extractedTexts.push(trimmed);
        else remainingItems.push(item);
        continue;
      }

      if (!isNonNullObject(item)) {
        remainingItems.push(item);
        continue;
      }

      const textValue = extractTextValue(item).trim();
      if (textValue && isTextOnlyContentRecord(item)) {
        extractedTexts.push(textValue);
        continue;
      }

      remainingItems.push(item);
    }

    return {
      extractedTexts,
      ...(remainingItems.length > 0 ? { remainingContent: remainingItems } : {}),
    };
  }

  if (!isNonNullObject(content)) return { extractedTexts: [] };

  const textValue = extractTextValue(content).trim();
  if (textValue && isTextOnlyContentRecord(content)) {
    return { extractedTexts: [textValue] };
  }

  return {
    extractedTexts: [],
    remainingContent: content,
  };
}

function extractSystemMessagesToInstructions(
  body: Record<string, unknown>,
): Record<string, unknown> {
  if (!Array.isArray(body.input) || body.input.length <= 0) return body;

  const extractedSystemTexts: string[] = [];
  const remainingInput: unknown[] = [];

  for (const item of body.input) {
    if (!isNonNullObject(item)) {
      remainingInput.push(item);
      continue;
    }
    if (asTrimmedString(item.type).toLowerCase() !== 'message') {
      remainingInput.push(item);
      continue;
    }
    if (asTrimmedString(item.role).toLowerCase() !== 'system') {
      remainingInput.push(item);
      continue;
    }

    const { extractedTexts, remainingContent } = splitExtractedSystemContent(item.content);
    if (extractedTexts.length > 0) {
      extractedSystemTexts.push(extractedTexts.join('\n'));
      if (remainingContent !== undefined) {
        remainingInput.push({
          ...item,
          content: remainingContent,
        });
      }
      continue;
    }

    remainingInput.push(item);
  }

  if (extractedSystemTexts.length <= 0) return body;

  const extractedInstructions = extractedSystemTexts.join('\n\n');
  const existingInstructions = typeof body.instructions === 'string' ? body.instructions : '';
  const nextInstructions = existingInstructions.trim()
    ? `${extractedInstructions}\n\n${existingInstructions}`
    : extractedInstructions;

  return {
    ...body,
    input: remainingInput,
    instructions: nextInstructions,
  };
}

function ensureCodexResponsesInstructions(
  body: Record<string, unknown>,
  sitePlatform: string,
): Record<string, unknown> {
  if (sitePlatform !== 'codex') return body;
  if (typeof body.instructions === 'string' && body.instructions.trim()) return body;
  return {
    ...body,
    instructions: CODEX_DEFAULT_INSTRUCTIONS,
  };
}

export function applyResponsesStorePolicy(
  body: Record<string, unknown>,
  sitePlatform: string,
): Record<string, unknown> {
  const platform = normalizePlatformAlias(sitePlatform);
  if ((platform !== 'codex' && platform !== 'sub2api') || body.store === false) return body;
  return {
    ...body,
    store: false,
  };
}

function stripCodexUnsupportedResponsesFields(
  body: Record<string, unknown>,
  sitePlatform: string,
): Record<string, unknown> {
  if (sitePlatform !== 'codex') return body;
  const next = { ...body };
  delete next.max_output_tokens;
  delete next.max_completion_tokens;
  delete next.max_tokens;
  delete next.stream_options;
  return next;
}

function applyCodexResponsesCompatibility(
  body: Record<string, unknown>,
  sitePlatform: string,
): Record<string, unknown> {
  if (sitePlatform !== 'codex') return body;
  return extractSystemMessagesToInstructions(body);
}

export function normalizeCodexResponsesBodyForProxy(
  body: Record<string, unknown>,
  sitePlatform: string,
): Record<string, unknown> {
  if (sitePlatform !== 'codex') return body;
  return applyResponsesStorePolicy(
    stripCodexUnsupportedResponsesFields(
      ensureCodexResponsesInstructions(
        applyCodexResponsesCompatibility(body, sitePlatform),
        sitePlatform,
      ),
      sitePlatform,
    ),
    sitePlatform,
  );
}
