import type { MarkdownRenderer } from 'vitepress';
import { contentHash, mapTitleUrls, validateMarkdown, type MarkdownEnvironment } from './translation.js';

type Translate = (source: string, existing?: string, feedback?: string) => Promise<string>;

const MAX_ATTEMPTS = 3;
class SectionLimitError extends Error {}

// 只扫描原文。记录替换后的边界，分段时不再用正则猜测嵌套标签在哪里结束。
function maskInline(
  md: MarkdownRenderer,
  text: string,
  env: MarkdownEnvironment,
  protect: (literal: string, code?: boolean) => string,
) {
  const state = new md.inline.State(text, md, env, []);
  const urls = new Map((md.linkify.match(text) ?? []).map(match => [match.index, match]));
  let out = '';
  const spans: [number, number][] = [];
  const appendSpan = (span: string) => {
    spans.push([out.length, out.length + span.length]);
    out += span;
  };
  const title = (value: string) => mapTitleUrls(md, value, protect);
  for (let i = 0; i < text.length;) {
    const url = urls.get(i);
    if (url) {
      appendSpan(protect(url.raw));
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

    state.pos = i;
    md.inline.skipToken(state);
    const end = state.pos;
    if (text[i] === '`') {
      const span = text.slice(i, end);
      appendSpan(/^`+$/.test(span) ? span : protect(span, true));
      i = end;
      continue;
    }

    const open = image ? i + 1 : i;
    const close = end > open + 1 ? md.helpers.parseLinkLabel(state, open, !image) : -1;
    if (close === -1) {
      out += text[i++];
      continue;
    }
    // 块解析器会登记未使用的引用定义。标题中的反引号是文字，只有 URL 需要保留。
    if (!image && end === close + 1 && text[end] === ':' && env.references) {
      const start = skipSpace(text, end + 1);
      const dest = md.helpers.parseLinkDestination(text, start, text.length);
      const ref = env.references[md.utils.normalizeReference(text.slice(i + 1, close))];
      if (dest.ok && ref?.href === md.normalizeLink(dest.str)) {
        const after = skipSpace(text, dest.pos);
        const parsed = md.helpers.parseLinkTitle(text, after, text.length);
        const stop = parsed.ok && parsed.str === ref.title ? parsed.pos : dest.pos;
        appendSpan(text.slice(i, start) + protect(text.slice(start, dest.pos)) + title(text.slice(dest.pos, stop)));
        i = stop;
        continue;
      }
    }
    const label = text.slice(i, open + 1) + maskInline(md, text.slice(open + 1, close), env, protect).text + ']';
    if (text[close + 1] !== '(' || text[end - 1] !== ')') {
      appendSpan(label + text.slice(close + 1, end));
    } else {
      const start = skipSpace(text, close + 2);
      const dest = md.helpers.parseLinkDestination(text, start, end);
      const target = dest.ok ? protect(text.slice(start, dest.pos)) : '';
      appendSpan(label + text.slice(close + 1, start) + target + title(text.slice(dest.ok ? dest.pos : start, end)));
    }
    i = end;
  }
  for (const match of out.matchAll(/<[^>]+>/g)) spans.push([match.index, match.index + match[0].length]);
  return { text: out, spans };
}

function skipSpace(text: string, start: number): number {
  while (start < text.length && /[ \t\n\r]/.test(text[start])) start++;
  return start;
}

/** Keep immutable blocks out of the model response and bound each translation request. */
export function prepareMarkdown(md: MarkdownRenderer, source: string, limit = 3_500) {
  const lines = source.split('\n');
  const prefix = `METAPI_LITERAL_${contentHash(source).slice(0, 12)}_`;
  const literals = new Map<string, string>();
  const protect = (literal: string, code = false) => {
    const raw = `${prefix}${literals.size}__`;
    const marker = code ? '`' + raw + '`' : raw;
    literals.set(marker, literal);
    return marker;
  };
  const env: MarkdownEnvironment = {};
  const ranges = md.parse(source, env).filter(token =>
    ['fence', 'code_block', 'html_block'].includes(token.type) && token.map,
  ).map(token => token.map!);
  const frontmatter = source.match(/^---\r?\n[\s\S]*?\r?\n---(?:\r?\n|$)/)?.[0];
  if (frontmatter) ranges.unshift([0, frontmatter.trimEnd().split('\n').length]);
  const masked = [...lines];
  for (const [start, end] of ranges) {
    if (masked.slice(start, end).every(line => line === '')) continue;
    masked[start] = protect(lines.slice(start, end).join('\n'));
    for (let i = start + 1; i < end; i += 1) masked[i] = '';
  }
  const chunks: string[] = [];
  const separators: string[] = [];
  let chunk = '';
  for (const raw of masked.join('\n').split(/\n\s*\n/)) {
    if (!raw.trim()) continue;
    const { text: block, spans } = maskInline(md, raw, env, protect);
    if (chunk && chunk.length + 2 + block.length > limit) { chunks.push(chunk); separators.push('\n\n'); chunk = ''; }
    if (block.length > limit) {
      let rest = block;
      while (rest.length > limit) {
        const offset = block.length - rest.length;
        const safe = (position: number) => !spans.some(([start, end]) => start < offset + position && offset + position < end);
        let cut = limit;
        const boundaries = [...rest.slice(0, limit).matchAll(/\n|[。！？；.!?;]\s*|\s+/g)].map(match => match.index! + match[0].length);
        const boundary = boundaries.reverse().find(position => position > limit / 2 && safe(position));
        if (boundary) cut = boundary;
        else while (cut > 0 && !safe(cut)) cut -= 1;
        if (!cut) throw new SectionLimitError('A protected Markdown span exceeds the translation section limit');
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
  let previous: string[] = [];
  if (existing) {
    try {
      previous = prepareMarkdown(md, existing).chunks;
    } catch (error) {
      // 旧译文仅供参考。它无法分段时仍可翻译当前原文。
      if (!(error instanceof SectionLimitError)) throw error;
    }
  }
  const translated: Array<{ text: string; changed: boolean }> = [];
  const translateChunk = async (chunk: string, index: number) => {
    const original = restore(chunk, chunk);
    if (!/\p{Script=Han}/u.test(chunk)) return { text: original, changed: false };
    const reference = previous.length === chunks.length ? previous[index] : '';
    let feedback = '';
    let attempts = MAX_ATTEMPTS;
    for (let attempt = 0; attempt < attempts; attempt += 1) {
      let raw: string;
      try {
        raw = feedback ? await translate(chunk, reference, feedback) : await translate(chunk, reference);
      } catch (error) {
        // 接口故障不是译文问题，不能把它作为校验反馈，也不追加第三次请求。
        if (attempt > 0) throw new Error(`Markdown section ${index + 1}/${chunks.length}: ${error instanceof Error ? error.message : 'translation failed'}`);
        attempts = 2;
        console.log(`Retrying Markdown section ${index + 1}/${chunks.length}`);
        continue;
      }
      try {
        const result = restore(raw, chunk);
        // 此处的校验原因会反馈给翻译服务，不能带上已还原的链接和代码。
        validateMarkdown(md, original, result, { includeProtectedDetails: false });
        return { text: result.trimEnd(), changed: true };
      } catch (error) {
        const reason = error instanceof Error ? error.message : 'translation failed';
        if (attempt === attempts - 1) throw new Error(`Markdown section ${index + 1}/${chunks.length}: ${reason}`);
        feedback = reason;
        console.log(`Retrying Markdown section ${index + 1}/${chunks.length} (${feedback})`);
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
  return validateMarkdown(md, source, joined + '\n', { includeProtectedDetails: false });
}
