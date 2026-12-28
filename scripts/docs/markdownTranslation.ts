import type { MarkdownRenderer } from 'vitepress';
import { contentHash, validateMarkdown } from './translation.js';

type Translate = (source: string, existing?: string, feedback?: string) => Promise<string>;

const MAX_ATTEMPTS = 3;

// 只扫描原文。链接标签里可能还有代码或图片，标题里的反引号则只是文字。
function maskInline(
  md: MarkdownRenderer,
  text: string,
  protectCode: (literal: string) => string,
  protectRaw: (literal: string) => string,
): string {
  const state = new md.inline.State(text, md, {}, []);
  const urls = new Map((md.linkify.match(text) ?? []).map(match => [match.index, match]));
  let out = '';
  for (let i = 0; i < text.length;) {
    const url = urls.get(i);
    if (url) {
      out += protectRaw(url.raw);
      i = url.lastIndex;
      continue;
    }
    if (text[i] === '\\') {
      out += text.slice(i, i + 2);
      i += 2;
      continue;
    }
    const image = text.startsWith('![', i);
    if (text[i] !== '[' && text[i] !== '`' && !image) {
      out += text[i++];
      continue;
    }

    // 让渲染器判断整个代码段、链接或图片是否成立，避免把普通的 ](文字) 当成地址。
    state.pos = i;
    md.inline.skipToken(state);
    const end = state.pos;
    if (text[i] === '`') {
      const span = text.slice(i, end);
      out += /^`+$/.test(span) ? span : protectCode(span);
      i = end;
      continue;
    }

    const open = image ? i + 1 : i;
    const close = end > open + 1 && text[end - 1] === ')'
      ? md.helpers.parseLinkLabel(state, open, !image) : -1;
    if (close === -1 || text[close + 1] !== '(') {
      out += text[i++];
      continue;
    }
    let start = close + 2;
    while (start < end && /[ \t\n]/.test(text[start])) start++;
    const dest = md.helpers.parseLinkDestination(text, start, end);
    out += text.slice(i, open + 1);
    out += maskInline(md, text.slice(open + 1, close), protectCode, protectRaw);
    out += text.slice(close, start);
    if (dest.ok && dest.pos > start) {
      out += protectRaw(text.slice(start, dest.pos));
      start = dest.pos;
    }
    out += text.slice(start, end);
    i = end;
  }
  return out;
}

/** Keep immutable blocks out of the model response and bound each translation request. */
export function prepareMarkdown(md: MarkdownRenderer, source: string, limit = 3_500) {
  const lines = source.split('\n');
  const prefix = `METAPI_LITERAL_${contentHash(source).slice(0, 12)}_`;
  const literals = new Map<string, string>();
  const ranges = md.parse(source, {}).filter(token =>
    ['fence', 'code_block', 'html_block'].includes(token.type) && token.map,
  ).map(token => token.map!);
  const frontmatter = source.match(/^---\r?\n[\s\S]*?\r?\n---(?:\r?\n|$)/)?.[0];
  if (frontmatter) ranges.unshift([0, frontmatter.trimEnd().split('\n').length]);
  const masked = [...lines];
  for (const [start, end] of ranges) {
    if (masked.slice(start, end).every(line => line === '')) continue;
    const marker = `${prefix}${literals.size}__`;
    literals.set(marker, lines.slice(start, end).join('\n'));
    masked[start] = marker;
    for (let i = start + 1; i < end; i += 1) masked[i] = '';
  }
  // Some examples contain Chinese inside code spans; they are still immutable code.
  const protectInline = (literal: string) => {
    const marker = '`' + `${prefix}${literals.size}__` + '`';
    literals.set(marker, literal);
    return marker;
  };
  const protectRaw = (literal: string) => {
    const marker = `${prefix}${literals.size}__`;
    literals.set(marker, literal);
    return marker;
  };
  const withInlineMarkers = masked.join('\n').split(/(\n\s*\n)/)
    .map(block => maskInline(md, block, protectInline, protectRaw)).join('');
  const chunks: string[] = [];
  const separators: string[] = [];
  let chunk = '';
  for (const block of withInlineMarkers.split(/\n\s*\n/)) {
    if (!block.trim()) continue;
    if (chunk && chunk.length + 2 + block.length > limit) { chunks.push(chunk); separators.push('\n\n'); chunk = ''; }
    if (block.length > limit) {
      let rest = block;
      while (rest.length > limit) {
        const protectedRanges = [...rest.matchAll(/`[^`]*`|!?\[[^\]]*\]\([^)]*\)|<[^>]+>/g)].map(match => [match.index!, match.index! + match[0].length]);
        const safe = (position: number) => !protectedRanges.some(([start, end]) => start < position && position < end);
        let cut = limit;
        const boundaries = [...rest.slice(0, limit).matchAll(/\n|[。！？；.!?;]\s*|\s+/g)].map(match => match.index! + match[0].length);
        const boundary = boundaries.reverse().find(position => position > limit / 2 && safe(position));
        if (boundary) cut = boundary;
        else while (cut > 0 && !safe(cut)) cut -= 1;
        if (!cut) throw new Error('A protected Markdown span exceeds the translation section limit');
        // Preserve original whitespace so splitting does not create extra paragraphs or list items.
        const part = rest.slice(0, cut);
        const separator = part.match(/\s*$/)![0];
        chunks.push(part.slice(0, part.length - separator.length));
        separators.push(separator);
        rest = rest.slice(cut);
      }
      chunk = rest;
      continue;
    }
    chunk += (chunk ? '\n\n' : '') + block;
  }
  if (chunk) chunks.push(chunk);
  const restore = (text: string, original: string) => {
    let result = text;
    for (const [marker, literal] of literals) {
      const expected = original.split(marker).length - 1;
      if (text.split(marker).length - 1 !== expected) throw new Error('Translation changed a protected block marker');
      if (expected) result = result.replace(marker, () => literal);
    }
    return result;
  };
  return { chunks, separators, restore };
}

export async function translateMarkdown(md: MarkdownRenderer, source: string, translate: Translate, existing = ''): Promise<string> {
  const { chunks, separators, restore } = prepareMarkdown(md, source);
  const previous = existing ? prepareMarkdown(md, existing) : undefined;
  const translated: Array<{ text: string; changed: boolean }> = [];
  const translateChunk = async (chunk: string, index: number) => {
    const original = restore(chunk, chunk);
    if (!/\p{Script=Han}/u.test(chunk)) return { text: original, changed: false };
    const reference = previous?.chunks.length === chunks.length ? previous.chunks[index] : '';
    let feedback = '';
    for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt += 1) {
      let raw: string;
      try {
        raw = feedback ? await translate(chunk, reference, feedback) : await translate(chunk, reference);
      } catch (error) {
        // 接口故障不是译文问题，不能把它作为校验反馈，也不追加第三次请求。
        if (attempt > 0) throw new Error(`Markdown section ${index + 1}/${chunks.length}: ${error instanceof Error ? error.message : 'translation failed'}`);
        console.log(`Retrying Markdown section ${index + 1}/${chunks.length}`);
        continue;
      }
      try {
        const result = restore(raw, chunk);
        validateMarkdown(md, original, result);
        return { text: result.trimEnd(), changed: true };
      } catch (error) {
        const reason = error instanceof Error ? error.message : 'translation failed';
        if (attempt === MAX_ATTEMPTS - 1) throw new Error(`Markdown section ${index + 1}/${chunks.length}: ${reason}`);
        feedback = reason;
        console.log(`Retrying Markdown section ${index + 1}/${chunks.length} (${reason})`);
      }
    }
    throw new Error('Markdown section was not translated');
  };
  for (let index = 0; index < chunks.length; index += 2) {
    translated.push(...await Promise.all(chunks.slice(index, index + 2).map((chunk, offset) => translateChunk(chunk, index + offset))));
  }
  // Validate globally so duplicate headings keep their original, unique anchor IDs.
  const joined = translated.map((section, index) => {
    const next = translated[index + 1];
    if (!next) return section.text;
    const separator = separators[index] ?? '';
    const needsSpace = !separator && (section.changed || next.changed)
      && !/\s$/.test(section.text) && !/^\s/.test(next.text);
    return section.text + (needsSpace ? ' ' : separator);
  }).join('');
  return validateMarkdown(md, source, joined + '\n');
}
