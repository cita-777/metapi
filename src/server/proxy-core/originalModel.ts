import { isRecord } from '../shared/values.js';
import { geminiGenerateContentInbound } from '../transformers/gemini/generate-content/inbound.js';

// 仅在 Fastify 已接受的 JSON 上定位字段。跳过完整的字符串和子树，不解析、重排无关的值。
function stringEnd(text: string, start: number) {
  for (let i = start + 1; i < text.length; i++) {
    if (text[i] === '\\') i++;
    else if (text[i] === '"') return i + 1;
  }
  return -1;
}

function skipSpace(text: string, i: number) {
  while (i < text.length && text.charCodeAt(i) <= 32) i++;
  return i;
}

function valueEnd(text: string, start: number) {
  let depth = 0;
  for (let i = start; i < text.length; i++) {
    const char = text[i];
    if (char === '"') {
      const end = stringEnd(text, i);
      if (end < 0) return -1;
      i = end - 1;
    } else if (char === '{' || char === '[') depth++;
    else if (char === '}' || char === ']') {
      if (depth === 0) return i;
      depth--;
    } else if (char === ',' && depth === 0) return i;
  }
  return -1;
}

// undefined 表示不存在，null 表示重复或无法定位。
function fieldStart(text: string, offset: number, name: string): number | null | undefined {
  let i = skipSpace(text, offset);
  if (text[i] !== '{') return null;
  let found: number | undefined;
  i = skipSpace(text, i + 1);
  while (text[i] !== '}') {
    if (text[i] !== '"') return null;
    const end = stringEnd(text, i);
    if (end < 0) return null;
    const key = JSON.parse(text.slice(i, end));
    i = skipSpace(text, end);
    if (text[i] !== ':') return null;
    i = skipSpace(text, i + 1);
    if (key === name) {
      if (found !== undefined) return null;
      found = i;
    }
    i = valueEnd(text, i);
    if (i < 0) return null;
    if (text[i] === ',') i = skipSpace(text, i + 1);
  }
  return found;
}

export function patchOriginalModel(
  text: string,
  body: Record<string, unknown>,
  model: string,
  kind: 'top' | 'path' | 'count',
) {
  const top = fieldStart(text, 0, 'model');
  if (top === null) return null;
  const original = { text, body };
  if (kind === 'path') return original;
  let start: number | null | undefined = top;
  let target = body;
  let nestedKey: string | undefined;
  if (kind === 'count') {
    const { fieldName, snakeName, countTokensModelName } = geminiGenerateContentInbound;
    const name = 'generateContentRequest';
    if (body[name] !== undefined && body[snakeName(name)] !== undefined) return null;
    nestedKey = fieldName(body, name);
    const nested = fieldStart(text, 0, nestedKey);
    const value = body[nestedKey];
    if (nested === undefined) return value === undefined ? original : null;
    if (nested === null || !isRecord(value)) return null;
    target = value;
    start = fieldStart(text, nested, 'model');
    if (start === undefined) return target.model === undefined ? original : null;
    model = countTokensModelName(target.model, model);
  }
  if (start == null || text[start] !== '"' || typeof target.model !== 'string') return null;
  const end = stringEnd(text, start);
  if (end < 0 || JSON.parse(text.slice(start, end)) !== target.model) return null;
  if (target.model === model) return original;
  const updated = { ...target, model };
  return {
    text: text.slice(0, start) + JSON.stringify(model) + text.slice(end),
    body: nestedKey ? { ...body, [nestedKey]: updated } : updated,
  };
}
