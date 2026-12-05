import { mkdir, readFile, writeFile, rm } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { docsRoot, localizedDocument, sourceDocuments } from '../../docs/.vitepress/docsCatalog.js';

// Materialized pages let VitePress 1.6 index Chinese content for local search.
const manifestPath = resolve(docsRoot, '.vitepress/generated-zh-pages.json');
const previous: string[] = existsSync(manifestPath) ? JSON.parse(await readFile(manifestPath, 'utf8')) : [];
const sources = sourceDocuments();
for (const source of sources) {
  const content = await readFile(resolve(docsRoot, source), 'utf8');
  const output = resolve(docsRoot, 'zh', source);
  await mkdir(dirname(output), { recursive: true });
  await writeFile(output, localizedDocument(content, source, 'zh'));
}
for (const source of previous) {
  if (!sources.includes(source) && !source.includes('..') && source !== 'index.md' && source.endsWith('.md')) {
    await rm(resolve(docsRoot, 'zh', source), { force: true });
  }
}
await writeFile(manifestPath, JSON.stringify(sources, null, 2) + '\n');
console.log(`Prepared ${sources.length} Chinese documentation pages`);
