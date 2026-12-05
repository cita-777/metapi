import { beforeAll, describe, expect, it, vi } from 'vitest';
import { createMarkdownRenderer, type MarkdownRenderer } from 'vitepress';
import { messagesToTranslate, translateText, validateMarkdown, validateMessages } from './translation.js';
import { prepareMarkdown, translateMarkdown } from './markdownTranslation.js';

let md: MarkdownRenderer;
beforeAll(async () => { md = await createMarkdownRenderer(process.cwd()); });
describe('Translation output contracts', () => {
  it('recreates a missing target even when source message hashes are unchanged', () => {
    const source = { title: '开始', hint: '你好' };
    expect(messagesToTranslate(source, source, false)).toEqual(source);
    expect(messagesToTranslate(source, source, true)).toEqual({});
    expect(messagesToTranslate({ ...source, hint: '欢迎' }, source, true)).toEqual({ hint: '欢迎' });
  });
  it('requires the same keys, nonempty translations and no untranslated prose', () => {
    const source = { title: '开始', hint: '你好' };
    expect(() => validateMessages(source, { title: 'Start', hint: 'Hello' })).not.toThrow();
    expect(() => validateMessages(source, { title: 'Start' })).toThrow('keys');
    expect(() => validateMessages(source, { title: '开始', hint: 'Hello' })).toThrow('Untranslated');
    expect(() => validateMessages(source, { title: '', hint: 'Hello' })).toThrow('Missing');
  });
  it('preserves links, code, heading levels and original anchor IDs', () => {
    const source = '# 快速开始\n\n## 部署\n\n使用 `docker` 和 [文档](./deployment.md#部署)。\n\n```sh\necho hello\n```\n';
    const target = '# Quick start\n\n## Deploy\n\nUse `docker` and the [guide](./deployment.md#部署).\n\n```sh\necho hello\n```\n';
    const output = validateMarkdown(md, source, target);
    expect(output).toContain('## Deploy {#部署}');
    expect(() => validateMarkdown(md, source, target.replace('echo hello', 'echo changed'))).toThrow('code');
    expect(() => validateMarkdown(md, source, target.replace('./deployment.md#部署', 'https://wrong.example'))).toThrow('link');
    expect(() => validateMarkdown(md, source, target.replace('## Deploy', '### Deploy'))).toThrow('heading');
  });
  it('rejects injected HTML, template expressions, frontmatter and incomplete translations', () => {
    for (const target of ['# Hello\n<script>alert(1)</script>', '# Hello\n{{danger()}}', '---\nlayout: evil\n---\n# Hello', '# 未翻译']) {
      expect(() => validateMarkdown(md, '# 你好', target)).toThrow();
    }
  });
  it('allows English inline order but rejects edits, duplicates and moves across paragraphs', () => {
    const source = '在 `config.ts` 中修改 `nav` 和 [说明](./guide.md)。\n\n使用 `npm run build`。';
    const target = 'Update `nav` and the [guide](./guide.md) in `config.ts`.\n\nUse `npm run build`.';
    expect(() => validateMarkdown(md, source, target)).not.toThrow();
    expect(() => validateMarkdown(md, source, target.replace('`nav`', '`other`'))).toThrow('code');
    expect(() => validateMarkdown(md, source, target.replace('`nav`', '`nav` `nav`'))).toThrow('code');
    expect(() => validateMarkdown(md, source, target.replace('`config.ts`', '`npm run build`').replace('Use `npm run build`', 'Use `config.ts`'))).toThrow('code');
  });
  it('validates alert titles, Markdown attributes, list steps and table rows', () => {
    const alert = '> [!TIP]\n> 内容\n';
    expect(() => validateMarkdown(md, alert, '> [!TIP] <span onclick="alert(1)">Tip</span>\n> Content')).toThrow();
    expect(() => validateMarkdown(md, alert, '> [!TIP] 未翻译\n> Content')).toThrow('Chinese');
    expect(() => validateMarkdown(md, '# 标题\n\n内容', '# Title\n\nContent {onclick=alert(1)}')).toThrow();
    expect(() => validateMarkdown(md, '# 标题\n\n1. 第一步\n2. 第二步', '# Title\n\n1. First step')).toThrow('structure');
    expect(() => validateMarkdown(md, '| 标题 |\n| --- |\n| 一 |\n| 二 |', '| Title |\n| --- |\n| One |')).toThrow('structure');
  });
  it('keeps large code blocks outside API input and restores their exact bytes', async () => {
    const code = '```bash\n# 中文注释\n' + 'echo unchanged\n'.repeat(500) + '```';
    const source = '# 开始\n\n' + code + '\n\n## 部署\n\n阅读说明。\n';
    const translate = vi.fn(async (chunk: string) => chunk.replace('开始', 'Start').replace('部署', 'Deploy').replace('阅读说明。', 'Read the guide.'));
    const output = await translateMarkdown(md, source, translate);
    expect(output).toContain(code);
    expect(output).toContain('## Deploy {#部署}');
    expect(translate.mock.calls[0][0]).not.toContain('echo unchanged');
    const { chunks, restore } = prepareMarkdown(md, source);
    expect(() => restore(chunks[0].replace(/METAPI_LITERAL_\w+/, ''), chunks[0])).toThrow('marker');
  });
  it('protects inline Chinese examples and backtick-containing code spans', async () => {
    const source = '# 配置\n\n名称为 `我的 New API`，保留 ``echo `value` ``。';
    const translate = vi.fn(async (chunk: string) => chunk.replace('配置', 'Configuration').replace('名称为', 'Name:').replace('，保留', ', preserve').replace('。', '.'));
    const output = await translateMarkdown(md, source, translate);
    expect(output).toContain('`我的 New API`');
    expect(output).toContain('``echo `value` ``');
    expect(translate.mock.calls[0][0]).not.toContain('我的 New API');
    expect(translate.mock.calls[0][0]).not.toContain('echo');
  });
  it('bounds a long paragraph without introducing extra paragraphs', async () => {
    const source = '# 说明\n\n' + '这是一段很长的操作说明。'.repeat(1000);
    const { chunks, separators, restore } = prepareMarkdown(md, source);
    expect(chunks.every(chunk => chunk.length <= 3500)).toBe(true);
    const restored = chunks.map((chunk, index) => restore(chunk, chunk) + (separators[index] || '')).join('');
    expect(md.render(restored)).toBe(md.render(source));
    const output = await translateMarkdown(md, source, async chunk => chunk.replaceAll('这是一段很长的操作说明。', 'These are long instructions. ').replace('说明', 'Instructions'));
    expect(md.parse(output, {}).filter(token => token.type === 'paragraph_open')).toHaveLength(1);
    expect(output).not.toContain('instructions.These');
  });
  it('does not hide unmatched backticks across paragraphs or restore huge reference blocks', async () => {
    const source = '输入一个 `\n\n另一个段落有 `。';
    const { chunks } = prepareMarkdown(md, source);
    expect(chunks.join('')).not.toContain('METAPI_LITERAL_');
    const code = '```sh\n' + 'echo reference\n'.repeat(1000) + '```';
    const translate = vi.fn(async (text: string, _existing?: string) => text.replace('开始', 'Start'));
    await translateMarkdown(md, '# 开始\n\n' + code, translate, '# Start\n\n' + code);
    expect(translate.mock.calls[0][1]).not.toContain('echo reference');
    expect(translate.mock.calls[0][1]!.length).toBeLessThan(3500);
  });
  it('rejects setext output that would drop the original anchor', () => {
    expect(() => validateMarkdown(md, '## 部署', 'Deploy\n------')).toThrow('ATX');
  });
  it.each(['> ', '  ', '- '])('preserves nested and indented ATX headings with prefix %j', (prefix) => {
    expect(validateMarkdown(md, `${prefix}## 部署`, `${prefix}## Deploy`)).toBe(`${prefix}## Deploy {#部署}`);
    expect(validateMarkdown(md, `${prefix}## API {#api}`, `${prefix}## API {#api}`)).toBe(`${prefix}## API {#api}`);
  });
  it('keeps an untranslated long URL intact across empty section separators', async () => {
    const source = 'https://example.com/' + 'a'.repeat(4000);
    const translate = vi.fn();
    expect(await translateMarkdown(md, source, translate)).toBe(source + '\n');
    expect(translate).not.toHaveBeenCalled();
  });
  it.each(['https://example.com/', 'http://example.com/'])('protects a long %s URL alongside translated prose before splitting', async (base) => {
    const url = base + 'a'.repeat(4000);
    const source = `说明 ${url} 后续说明。`;
    const translate = vi.fn(async (chunk: string) => chunk.replace('后续说明。', 'More instructions.').replace('说明', 'Instructions:'));
    expect(await translateMarkdown(md, source, translate)).toBe(`Instructions: ${url} More instructions.\n`);
    expect(translate.mock.calls.every(([chunk]) => chunk.length <= 3500 && !chunk.includes(url))).toBe(true);
  });
  it('retries only an invalid section and computes duplicate anchors across the whole document', async () => {
    const section = '这里是说明。'.repeat(600);
    const source = '# 开始\n\n' + section + '\n\n## 重复\n\n一。\n\n## 重复\n\n二。';
    let failed = false;
    const translate = vi.fn(async (chunk: string) => {
      if (!failed) { failed = true; return chunk; }
      return chunk.replaceAll('这里是说明。', 'Instructions.').replaceAll('开始', 'Start').replaceAll('重复', 'Repeated').replaceAll('一。', 'One.').replaceAll('二。', 'Two.');
    });
    const output = await translateMarkdown(md, source, translate);
    expect(output).toContain('## Repeated {#重复}');
    expect(output).toContain('## Repeated {#重复-1}');
    expect(translate.mock.calls.filter(([chunk]) => chunk === translate.mock.calls[0][0])).toHaveLength(2);
  });
  it('sends the selected model, refuses redirects and does not expose provider errors', async () => {
    const fetcher = vi.fn().mockResolvedValue(new Response(JSON.stringify({ choices: [{ finish_reason: 'stop', message: { content: '{"title":"Start"}' } }] })));
    const config = { key: 'secret-test-key', baseUrl: 'https://provider.example/v1/', model: 'selected-model' };
    expect(await translateText(config, '{"title":"开始"}', '', fetcher)).toContain('Start');
    const [url, request] = fetcher.mock.calls[0];
    expect(String(url)).toBe('https://provider.example/v1/chat/completions');
    expect(request.redirect).toBe('error');
    expect(JSON.parse(request.body).model).toBe('selected-model');
    expect(JSON.parse(request.body).messages.at(-1).content).toBe('{"title":"开始"}');
    fetcher.mockResolvedValueOnce(new Response('echoed secret-test-key', { status: 502 }));
    await expect(translateText(config, 'hello', '', fetcher)).rejects.toThrow('HTTP 502');
    fetcher.mockResolvedValueOnce(new Response(JSON.stringify({ choices: [{ finish_reason: 'length', message: { content: 'partial' } }] })));
    await expect(translateText(config, 'hello', '', fetcher)).rejects.toThrow('truncated');
  });
});
