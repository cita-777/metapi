import { isRecord } from '../shared/values.js';
import { geminiGenerateContentInbound } from '../transformers/gemini/generate-content/inbound.js';

// 逐字扫描和 indexOf 的切换间距，不限制字符串长度。只处理已经解析成功的 JSON。
const ESCAPE_SCAN_DISTANCE = 16;

function stringEnd(text: string, start: number) {
  let i = start + 1;
  while (i < text.length) {
    const quote = text.indexOf('"', i);
    if (quote < 0) return -1;
    // 连续反斜杠为奇数时，紧随其后的引号仍在字符串内。
    let first = quote;
    while (text[first - 1] === '\\') first--;
    if ((quote - first) % 2 === 0) return quote + 1;

    // 代码和工具参数常包含密集的转义引号。在转义附近逐字读取，回到普通文本后再批量跳过。
    i = quote + 1;
    let until = i + ESCAPE_SCAN_DISTANCE;
    while (i < until && i < text.length) {
      const char = text[i++];
      if (char === '"') return i;
      if (char === '\\') {
        i++;
        until = i + ESCAPE_SCAN_DISTANCE;
      }
    }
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
    const literal = text.slice(i + 1, end - 1);
    const key = literal.includes('\\') ? JSON.parse(text.slice(i, end)) : literal;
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

export function hasUniqueProject(text: string) {
  return fieldStart(text, 0, 'project') != null;
}

export function patchOriginalModel(
  text: string,
  body: Record<string, unknown>,
  model: string,
  kind: 'top' | 'path' | 'count',
) {
  // Fastify 解析时可能已移除 BOM，此时原文无法直接用 JSON.parse 读取。
  if (text[skipSpace(text, 0)] !== '{') return null;
  // 公开 Gemini 的模型名通常只在 URL 中。解析后的对象没有这个键时，原文也不可能有重名键。
  const top = Object.hasOwn(body, 'model') ? fieldStart(text, 0, 'model') : undefined;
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
