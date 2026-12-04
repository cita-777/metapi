import type { MarkdownRenderer } from 'vitepress';
import { contentHash, validateMarkdown } from './translation.js';

type Translate = (source: string, existing?: string) => Promise<string>;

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
  const withInlineMarkers = masked.join('\n').replace(/(?<!`)(`+)(?!`)([\s\S]*?)(?<!`)\1(?!`)/g, (literal) => {
    const marker = '`' + `${prefix}${literals.size}__` + '`';
    literals.set(marker, literal);
    return marker;
  });
  const chunks: string[] = [];
  let chunk = '';
  for (const block of withInlineMarkers.split(/\n\s*\n/)) {
    if (!block.trim()) continue;
    if (chunk && chunk.length + block.length > limit) { chunks.push(chunk); chunk = ''; }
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
  return { chunks, restore };
}

export async function translateMarkdown(md: MarkdownRenderer, source: string, translate: Translate, existing = ''): Promise<string> {
  const { chunks, restore } = prepareMarkdown(md, source);
  const previous = existing ? prepareMarkdown(md, existing) : undefined;
  const translated: string[] = [];
  const translateChunk = async (chunk: string, index: number): Promise<string> => {
    const original = restore(chunk, chunk);
    if (!/\p{Script=Han}/u.test(chunk)) return original;
    for (let attempt = 0; attempt < 2; attempt += 1) {
      try {
        const reference = previous?.chunks.length === chunks.length
          ? previous.restore(previous.chunks[index], previous.chunks[index]) : '';
        const result = restore(await translate(chunk, reference), chunk);
        validateMarkdown(md, original, result);
        return result.trimEnd();
      } catch (error) {
        if (attempt === 1) throw new Error(`Markdown section ${index + 1}/${chunks.length}: ${error instanceof Error ? error.message : 'translation failed'}`);
        console.log(`Retrying Markdown section ${index + 1}/${chunks.length}`);
      }
    }
    throw new Error('Markdown section was not translated');
  };
  for (let index = 0; index < chunks.length; index += 2) {
    translated.push(...await Promise.all(chunks.slice(index, index + 2).map((chunk, offset) => translateChunk(chunk, index + offset))));
  }
  // Validate globally so duplicate headings keep their original, unique anchor IDs.
  return validateMarkdown(md, source, translated.join('\n\n') + '\n');
}
