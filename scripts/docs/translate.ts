import { existsSync } from 'node:fs';
import { mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { createMarkdownRenderer } from 'vitepress';
import { docsRoot, sourceDocuments } from '../../docs/.vitepress/docsCatalog.js';
import { contentHash, messagesToTranslate, parseMessages, translateText, validateMessages } from './translation.js';
import { translateMarkdown } from './markdownTranslation.js';
import { sharedMessages } from '../../src/web/i18n.js';
import { messages as interfaceMessages } from '../../src/web/v2g/src/i18n.js';

type Entry = { sourceHash: string; targetHash: string; messages?: Record<string, string> };
type Manifest = Record<string, Entry>;
const root = fileURLToPath(new URL('../../', import.meta.url));
const manifestPath = resolve(root, 'docs/.vitepress/translation-state.json');
const sourceMessages = 'docs/.vitepress/theme/locales/zh-CN.json';
const targetMessages = 'docs/.vitepress/theme/locales/en.json';
const { values } = parseArgs({ options: {
  mode: { type: 'string', default: 'changed' }, file: { type: 'string', multiple: true },
  'dry-run': { type: 'boolean' }, probe: { type: 'boolean' }, force: { type: 'boolean' },
  'record-existing': { type: 'boolean' },
} });
if (!['changed', 'missing', 'all'].includes(values.mode!)) throw new Error('Mode must be changed, missing, or all');
const config = {
  key: process.env.DOCS_TRANSLATION_API_KEY || '',
  baseUrl: process.env.DOCS_TRANSLATION_BASE_URL || '',
  model: process.env.DOCS_TRANSLATION_MODEL || '',
  terms: { ...sharedMessages, ...interfaceMessages },
};
const read = (path: string) => readFile(resolve(root, path), 'utf8');
const exists = (path: string) => existsSync(resolve(root, path));
const write = async (path: string, text: string) => {
  const target = resolve(root, path);
  await mkdir(dirname(target), { recursive: true });
  const temporary = `${target}.tmp`;
  await writeFile(temporary, text);
  await rename(temporary, target);
};
const requireConfig = () => {
  if (!config.key || !config.baseUrl || !config.model) throw new Error('Set DOCS_TRANSLATION_API_KEY, DOCS_TRANSLATION_BASE_URL and DOCS_TRANSLATION_MODEL');
};

async function run() {
  if (values.probe) {
    requireConfig();
    const source = { ready: '待命', start: '开始使用' };
    const translated = parseMessages(await translateText(config, JSON.stringify(source)));
    validateMessages(source, translated);
    console.log(JSON.stringify({ status: 'ok', model: config.model, translation: translated }));
    return;
  }
  const manifest: Manifest = existsSync(manifestPath) ? JSON.parse(await readFile(manifestPath, 'utf8')) : {};
  const candidates = [
    ...sourceDocuments().map(path => ({ source: 'docs/' + path, target: 'docs/en/' + path })),
    { source: sourceMessages, target: targetMessages },
  ];
  if (values.file?.some(path => !candidates.some(item => item.source === path))) throw new Error('Only canonical documentation or homepage messages can be translated');
  const selected = candidates.filter(item => !values.file || values.file.includes(item.source));
  let count = 0;
  const md = await createMarkdownRenderer(docsRoot);
  for (const { source, target } of selected) {
    const content = await read(source);
    const previous = exists(target) ? await read(target) : '';
    const entry = manifest[source];
    const messages = source === sourceMessages ? JSON.parse(content) as Record<string, string> : undefined;
    if (values['record-existing']) {
      if (!previous) continue;
      if (messages) validateMessages(messages, JSON.parse(previous));
      if (!values['dry-run']) manifest[source] = { sourceHash: contentHash(content), targetHash: contentHash(previous), ...(messages && { messages }) };
      console.log(`Recorded existing translation: ${target}`);
      continue;
    }
    if (values.mode === 'missing' && previous) continue;
    if (values.mode !== 'all' && previous && entry?.sourceHash === contentHash(content)) continue;
    if (previous && (!entry || entry.targetHash !== contentHash(previous)) && !values.force) {
      console.log(`Preserved manual translation: ${target}; use --record-existing after review or --force to replace`);
      continue;
    }
    console.log(`${values['dry-run'] ? 'Would translate' : 'Translating'}: ${source} -> ${target}`);
    if (values['dry-run']) continue;
    requireConfig();
    let translated: string;
    if (messages) {
      const changed = messagesToTranslate(messages, entry?.messages, Boolean(previous), values.mode === 'all');
      const delta = Object.keys(changed).length ? parseMessages(await translateText(config, JSON.stringify(changed))) : {};
      validateMessages(changed, delta);
      const merged = { ...(previous ? JSON.parse(previous) : {}), ...delta };
      const result = Object.fromEntries(Object.keys(messages).map(key => [key, merged[key]]));
      validateMessages(messages, result);
      translated = JSON.stringify(result, null, 2) + '\n';
    } else {
      const result = await translateMarkdown(
        md,
        content,
        (chunk, existing, feedback) => translateText(config, chunk, existing, undefined, feedback),
        previous,
      );
      translated = result;
    }
    await write(target, translated);
    manifest[source] = { sourceHash: contentHash(content), targetHash: contentHash(translated), ...(messages && { messages }) };
    await write(manifestPath, JSON.stringify(manifest, null, 2) + '\n');
    count += 1;
  }
  // Remove only unedited generated files whose source was removed. Never delete manual translations.
  if (!values.file && !values['record-existing']) {
    const current = new Set(candidates.map(item => item.source));
    for (const [source, entry] of Object.entries(manifest)) {
      if (current.has(source) || !source.startsWith('docs/') || !source.endsWith('.md') || source.includes('..')) continue;
      const target = 'docs/en/' + source.slice('docs/'.length);
      if (exists(target) && contentHash(await read(target)) !== entry.targetHash) continue;
      if (values['dry-run']) console.log(`Would remove orphaned translation: ${target}`);
      else { await rm(resolve(root, target), { force: true }); delete manifest[source]; }
    }
  }
  if (!values['dry-run']) await write(manifestPath, JSON.stringify(manifest, null, 2) + '\n');
  console.log(`Translation run complete: ${count} file(s) updated`);
}

run().catch(error => {
  const message = error instanceof Error ? error.message : 'Translation failed';
  console.error(config.key ? message.replaceAll(config.key, '[redacted]') : message);
  process.exitCode = 1;
});
