import type { MarkdownRenderer } from 'vitepress';
import { contentHash, validateMarkdown } from './translation.js';

type Translate = (source: string, existing?: string, feedback?: string) => Promise<string>;

const MAX_ATTEMPTS = 3;

/** Mask Markdown inline link/image destinations ([label](dest) / ![alt](src)) without touching link labels or titles. */
function protectLinkDestinations(text: string, protect: (literal: string) => string): string {
  let out = '';
  let i = 0;
  while (i < text.length) {
    const marker = text.indexOf('](', i);
    if (marker === -1) {
      out += text.slice(i);
      break;
    }
    out += text.slice(i, marker + 2);
    let j = marker + 2;
    while (j < text.length && (text[j] === ' ' || text[j] === '\t')) {
      out += text[j];
      j += 1;
    }
    if (j >= text.length || text[j] === ')') {
      i = j;
      continue;
    }
    const destStart = j;
    if (text[j] === '<') {
      j += 1;
      while (j < text.length && text[j] !== '>' && text[j] !== '\n') {
        j += text[j] === '\\' && j + 1 < text.length ? 2 : 1;
      }
      if (j < text.length && text[j] === '>') {
        const inner = text.slice(destStart + 1, j);
        out += inner && !inner.includes('METAPI_LITERAL_') ? `<${protect(inner)}>` : text.slice(destStart, j + 1);
        i = j + 1;
      } else {
        out += text.slice(destStart, j);
        i = j;
      }
      continue;
    }
    let depth = 0;
    while (j < text.length) {
      const ch = text[j];
      if (ch === '\\' && j + 1 < text.length) { j += 2; continue; }
      if (ch === '(') { depth += 1; j += 1; continue; }
      if (ch === ')') {
        if (depth === 0) break;
        depth -= 1; j += 1; continue;
      }
      if (/\s/.test(ch)) break;
      j += 1;
    }
    let k = j;
    while (k < text.length && text[k] !== ')' && text[k] !== '\n') k += 1;
    if (j > destStart && k < text.length && text[k] === ')') {
      const dest = text.slice(destStart, j);
      out += dest.includes('METAPI_LITERAL_') ? dest : protect(dest);
    } else {
      out += text.slice(destStart, j);
    }
    i = j;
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
  const withInlineMarkers = masked.join('\n').split(/(\n\s*\n)/).map(block => {
    const inline = block.replace(/(?<!`)(`+)(?!`)([\s\S]*?)(?<!`)\1(?!`)/g, protectInline);
    // 保护 Markdown 链接与图片目标（含中文锚点如 /configuration#概述），避免模型改写 href/src。
    const withProtectedLinks = protectLinkDestinations(inline, protectRaw);
    // 与渲染器使用同一 URL 识别规则，超长链接在分段前整体保护。
    const matches = md.linkify.match(withProtectedLinks) ?? [];
    let result = '';
    let cursor = 0;
    for (const match of matches) {
      const marker = protectRaw(match.raw);
      result += withProtectedLinks.slice(cursor, match.index) + marker;
      cursor = match.lastIndex;
    }
    return result + withProtectedLinks.slice(cursor);
  }).join('');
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
    let feedback = '';
    for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt += 1) {
      try {
        const reference = previous?.chunks.length === chunks.length
          ? previous.chunks[index] : '';
        const raw = feedback ? await translate(chunk, reference, feedback) : await translate(chunk, reference);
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
