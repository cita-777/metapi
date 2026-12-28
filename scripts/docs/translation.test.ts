import { once } from 'node:events';
import { createServer, type IncomingMessage, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { Duplex } from 'node:stream';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { createMarkdownRenderer, type MarkdownRenderer } from 'vitepress';
import { WebSocketServer, type WebSocket } from 'ws';
import { interfaceTerms, messagesToTranslate, translateText, validateMarkdown, validateMessages } from './translation.js';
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
  it('protects Markdown link and image destinations including Chinese anchors, parentheses and titles', async () => {
    const source = [
      '详见 [配置说明 → 概述](/configuration#概述) 和 [文档](./guide.md#锚点 "中文标题")。',
      '参考 [词条](https://en.wikipedia.org/wiki/Foo_(bar)) 与 [空格路径](<./my doc.md#节>)。',
      '![站点管理](./screenshots/site-management.png)',
    ].join('\n\n');
    const translate = vi.fn(async (chunk: string) => chunk
      .replace('详见', 'See')
      .replace('配置说明 → 概述', 'Configuration → Overview')
      .replace('和', 'and')
      .replace('文档', 'guide')
      .replace('中文标题', 'English title')
      .replace('参考', 'Check')
      .replace('词条', 'article')
      .replace('与', 'and')
      .replace('空格路径', 'spaced path')
      .replace('站点管理', 'Site management')
      .replaceAll('。', '.'));
    const output = await translateMarkdown(md, source, translate);
    const sent = translate.mock.calls[0][0];
    expect(sent).not.toContain('/configuration#概述');
    expect(sent).not.toContain('./guide.md#锚点');
    expect(sent).not.toContain('Foo_(bar)');
    expect(sent).not.toContain('./my doc.md#节');
    expect(sent).not.toContain('./screenshots/site-management.png');
    expect(sent).toContain('"中文标题"');
    expect(output).toContain('[Configuration → Overview](/configuration#概述)');
    expect(output).toContain('[guide](./guide.md#锚点 "English title")');
    expect(output).toContain('[article](https://en.wikipedia.org/wiki/Foo_(bar))');
    expect(output).toContain('[spaced path](<./my doc.md#节>)');
    expect(output).toContain('![Site management](./screenshots/site-management.png)');
  });
  it('leaves unmatched, escaped and incomplete links as translatable prose', async () => {
    const source = '](中文) \\[label](中文) [bad](foo 中文) [bad](中文';
    const translate = vi.fn(async (chunk: string) => chunk.replaceAll('中文', 'text'));
    await expect(translateMarkdown(md, source, translate)).resolves.toBe(source.replaceAll('中文', 'text') + '\n');
    expect(translate).toHaveBeenCalledOnce();
  });

  it('protects URLs containing link syntax and URLs inside labels without nested markers', () => {
    const source = 'https://example.com/[x](y) [https://a.com/x](/b)';
    const { chunks, restore } = prepareMarkdown(md, source);
    expect(chunks[0]).not.toMatch(/https:|\/b/);
    expect(restore(chunks[0], chunks[0])).toBe(source);
  });

  it.each(['', '!'])('translates backticks inside %s link titles and keeps the title', async (prefix) => {
    const source = prefix + '[文档](./guide.md "示例：`中文`") 和 `中文`';
    const output = await translateMarkdown(md, source, async chunk =>
      chunk.replace('文档', 'Docs').replace('示例：`中文`', 'Example `text`').replace('和', 'and'));
    expect(output).toBe(prefix + '[Docs](./guide.md "Example `text`") and `中文`\n');
    for (const title of ['', ' ""', ' "   "']) {
      expect(() => validateMarkdown(md, source, prefix + '[Docs](./guide.md' + title + ') and `中文`')).toThrow();
    }
  });

  it('protects reference destinations even when unused and translates literal backticks in titles', async () => {
    const source = '[文档][ref]\n\n[ref]: ./guide.md "使用 `中文` 标题"\n[unused]: <./my doc.md#部署>';
    const translate = vi.fn(async (chunk: string) => chunk.replace('文档', 'Guide').replace('使用 `中文` 标题', 'Use `text` here'));
    const output = await translateMarkdown(md, source, translate);
    expect(translate).toHaveBeenCalledOnce();
    expect(translate.mock.calls[0][0]).not.toMatch(/guide\.md|my doc/);
    expect(output).toBe('[Guide][ref]\n\n[ref]: ./guide.md "Use `text` here"\n[unused]: <./my doc.md#部署>\n');
    expect(() => validateMarkdown(md, source, output.replace('my doc', 'other'))).toThrow('link');
  });

  it.each([3462, 3463])('keeps nested labels and destinations together near offset %i', async (count) => {
    const source = '段'.repeat(count) + '[a[b]](中文) 和 ![图[片]](./图.png "图片")';
    const translate = vi.fn(async (chunk: string) => chunk.replaceAll('段', 'a').replace('和', 'and')
      .replace('图[片]', 'im[age]').replace('图片', 'Image'));
    const output = await translateMarkdown(md, source, translate);
    expect(output).toContain('[a[b]](中文) and ![im[age]](./图.png "Image")');
    expect(translate.mock.calls.every(([chunk]) => chunk.length <= 3500 && !chunk.includes('中文'))).toBe(true);
    expect(translate).toHaveBeenCalledTimes(2);
  });

  it('accepts a consistent reference rename across chunks and still checks the destination', async () => {
    const source = '段'.repeat(3480) + '[文档][中文]\n\n[中文]: ./guide.md "标题"';
    const translate = vi.fn(async (chunk: string) => chunk.replaceAll('段', 'a')
      .replace('文档', 'Guide').replaceAll('中文', 'text').replace('标题', 'Title'));
    const output = await translateMarkdown(md, source, translate);
    expect(output).toContain('[Guide][text]\n\n[text]: ./guide.md "Title"');
    expect(translate).toHaveBeenCalledTimes(2);
    expect(() => validateMarkdown(md, source, output.replace('guide.md', 'other.md'))).toThrow('link');
    expect(() => validateMarkdown(md, source, output.replace(' "Title"', ''))).toThrow('link');
  });

  it('rejects a changed cross-section reference without exposing its targets', async () => {
    const source = '段'.repeat(3480) + '[文档][a]\n\n[a]: ./one.md\n[b]: ./two.md';
    const run = translateMarkdown(md, source, async text => text.replaceAll('段', 'a').replace('[文档][a]', '[Docs][b]'));
    await expect(run).rejects.toThrow(/^Translation changed code, HTML, or link targets$/);
  });

  it('omits an oversized reference translation but still enforces the source limit', async () => {
    const long = '[a[b]' + 'x'.repeat(3500) + '](./guide.md)';
    const translate = vi.fn(async (_text: string, _existing?: string) => 'Guide');
    await expect(translateMarkdown(md, '指南', translate, long)).resolves.toBe('Guide\n');
    expect(translate).toHaveBeenCalledWith('指南', '');
    await expect(translateMarkdown(md, long, translate)).rejects.toThrow('section limit');
    expect(translate).toHaveBeenCalledOnce();
  });

  it('keeps an entire linked image together while translating its label and titles', async () => {
    const source = '段'.repeat(3480) + '[![图[片]](./图.png "截图")](./guide.md "文档")';
    const translate = vi.fn(async (chunk: string) => chunk.replaceAll('段', 'a')
      .replace('图[片]', 'im[age]').replace('截图', 'Preview').replace('文档', 'Guide'));
    const output = await translateMarkdown(md, source, translate);
    expect(output).toContain('[![im[age]](./图.png "Preview")](./guide.md "Guide")');
    expect(translate).toHaveBeenCalledTimes(2);
    expect(translate.mock.calls[1][0]).toContain('图[片]');
    expect(translate.mock.calls[1][0]).not.toMatch(/\.png|guide\.md/);
  });

  it.each(['', '!'])('keeps URLs in %s link titles out of both translation inputs', async prefix => {
    const source = prefix + '[链接](./guide "详见 https://example.org/目录")';
    const target = prefix + '[Link](./guide "See https://example.org/目录")';
    const translate = vi.fn(async (chunk: string, _existing?: string) => chunk.replace('链接', 'Link').replace('详见', 'See'));
    const output = await translateMarkdown(md, source, translate, target);
    expect(translate).toHaveBeenCalledOnce();
    expect(translate.mock.calls[0].join('')).not.toContain('example.org');
    expect(output).toBe(target + '\n');
    expect(() => validateMarkdown(md, source, output.replace('example.org', 'other.org'))).toThrow('link');
  });

  it('stops after the single transport retry even when that response fails validation', async () => {
    const translate = vi.fn().mockRejectedValueOnce(new Error('upstream_unavailable')).mockResolvedValue('指南');
    await expect(translateMarkdown(md, '指南', translate)).rejects.toThrow('Chinese prose');
    expect(translate).toHaveBeenCalledTimes(2);
  });

  it('omits protected destinations from retry feedback when a marker is misplaced', async () => {
    const translate = vi.fn(async (chunk: string, _existing?: string, feedback?: string) => {
      const text = chunk.replace('文档', 'Guide');
      return feedback ? text : text.replace('](', '](other/');
    });
    const output = await translateMarkdown(md, '[文档](./guide.md#概述)', translate);
    expect(output).toBe('[Guide](./guide.md#概述)\n');
    expect(translate).toHaveBeenCalledTimes(2);
    expect(translate.mock.calls[1][2]).toContain('link targets');
    expect(translate.mock.calls[1][2]).not.toMatch(/guide\.md|概述/);
  });

  it('does not send transport errors to the translator as validation feedback', async () => {
    const translate = vi.fn(async () => { throw new Error('upstream_unavailable'); });
    await expect(translateMarkdown(md, '指南', translate)).rejects.toThrow('Markdown section 1/1: upstream_unavailable');
    expect(translate).toHaveBeenCalledTimes(2);
    expect(translate).toHaveBeenLastCalledWith('指南', '');
  });

  it('reports specific validation failures and passes feedback on retry', async () => {
    const source = '可选预设（轻享 AI）。';
    const feedbacks: Array<string | undefined> = [];
    const translate = vi.fn(async (_chunk: string, _existing?: string, feedback?: string) => {
      feedbacks.push(feedback);
      if (feedbacks.length === 1) return 'Optional preset (轻享 AI).';
      if (feedbacks.length === 2) return 'Optional preset (仍未翻译).';
      return 'Optional preset (Qingxiang AI).';
    });
    const output = await translateMarkdown(md, source, translate);
    expect(output).toBe('Optional preset (Qingxiang AI).\n');
    expect(feedbacks[0]).toBeUndefined();
    expect(feedbacks[1]).toContain('Translation still contains Chinese prose');
    expect(feedbacks[1]).toContain('轻享');
    expect(feedbacks[2]).toContain('仍未翻译');
    expect(() => validateMarkdown(md, '见 [概述](/configuration#概述)。', 'See [Overview](/configuration#overview).')).toThrow('/configuration#概述');
  });
});

type ResponseRequest = { type: string; model: string; instructions: string; store: boolean; input: Array<{ content: Array<{ text: string }> }> };

describe('Responses WebSocket transport', () => {
  const config = { key: 'secret-test-key', baseUrl: '', model: 'selected-model' };
  let server: WebSocketServer;
  let http: Server;
  let onUpgrade: ((socket: Duplex) => void) | undefined;
  let onRequest: (socket: WebSocket, request: ResponseRequest) => void;
  let upgrades: IncomingMessage[];
  const complete = (text: string) => (socket: WebSocket) => {
    for (const delta of text.match(/[\s\S]{1,5}/g) ?? []) socket.send(JSON.stringify({ type: 'response.output_text.delta', delta }));
    socket.send(JSON.stringify({ type: 'response.completed', response: {} }));
  };
  const rejectUpgrade = (status: string, body: string, headers = '') => (socket: Duplex) => {
    socket.end(`HTTP/1.1 ${status}\r\nContent-Length: ${Buffer.byteLength(body)}\r\n${headers}\r\n${body}`);
  };

  beforeEach(async () => {
    upgrades = [];
    onUpgrade = undefined;
    server = new WebSocketServer({ noServer: true });
    http = createServer();
    http.on('upgrade', (request, socket, head) => {
      upgrades.push(request);
      if (onUpgrade) return onUpgrade(socket);
      server.handleUpgrade(request, socket, head, client => client.on('message', data => onRequest(client, JSON.parse(String(data)))));
    });
    http.listen(0, '127.0.0.1');
    await once(http, 'listening');
    config.baseUrl = `http://127.0.0.1:${(http.address() as AddressInfo).port}/v1/`;
  });
  afterEach(async () => {
    server.clients.forEach(client => client.terminate());
    http.close();
    await once(http, 'close');
  });

  it('sends the selected model and client identity and joins the streamed text', async () => {
    const requests: ResponseRequest[] = [];
    onRequest = (socket, request) => { requests.push(request); complete('{"title":"Start"}')(socket); };
    expect(await translateText(config, '{"title":"开始"}', '{"title":"Begin"}')).toBe('{"title":"Start"}\n');
    expect(upgrades[0].url).toBe('/v1/responses');
    expect(upgrades[0].headers).toMatchObject({
      authorization: 'Bearer secret-test-key', originator: 'metapi_docs_translator', 'user-agent': 'metapi-docs-translator/1.0',
    });
    expect(requests[0]).toMatchObject({ type: 'response.create', model: 'selected-model', store: false });
    const texts = requests[0].input.map(item => item.content[0].text);
    expect(texts[0]).toContain('{"title":"Begin"}');
    expect(texts.at(-1)).toBe('{"title":"开始"}');
  });
  it('includes validation feedback in retry requests', async () => {
    const requests: ResponseRequest[] = [];
    onRequest = (socket, request) => { requests.push(request); complete('Optional preset (Qingxiang AI).')(socket); };
    await translateText(config, '可选预设（轻享 AI）。', '', undefined, 'Translation still contains Chinese prose: 轻享');
    const texts = requests[0].input.map(item => item.content[0].text);
    expect(texts).toHaveLength(2);
    expect(texts[0]).toContain('Translation still contains Chinese prose: 轻享');
    expect(texts[1]).toBe('可选预设（轻享 AI）。');
  });
  it('gives the model only the interface labels quoted in the section', async () => {
    let instructions = '';
    onRequest = (socket, request) => { instructions = request.instructions; complete('Done')(socket); };
    const terms = { 设置: 'Settings', 更新中心: 'Update center', 保存更新配置: 'Save update settings', 站点: 'Sites' };
    await translateText({ ...config, terms }, '打开“设置 → 更新中心”，点击「保存更新配置」。站点不变，“未收录”也不变。');
    expect(instructions).toContain('{"设置":"Settings","更新中心":"Update center","保存更新配置":"Save update settings"}');
    expect(interfaceTerms('点击“constructor”', terms)).toEqual({});
  });
  it('reports rejected handshakes with a safe error code only', async () => {
    onUpgrade = rejectUpgrade('403 Forbidden', JSON.stringify({ error: { code: 'official_client_required', message: 'echoed secret-test-key' } }));
    await expect(translateText(config, '你好')).rejects.toThrow(/^Translation API returned HTTP 403 \(official_client_required\)$/);
    onUpgrade = rejectUpgrade('502 Bad Gateway', 'echoed secret-test-key');
    await expect(translateText(config, '你好')).rejects.toThrow(/^Translation API returned HTTP 502$/);
    onUpgrade = rejectUpgrade('200 OK', '<html></html>');
    await expect(translateText(config, '你好')).rejects.toThrow('includes /v1');
    upgrades = [];
    onUpgrade = rejectUpgrade('302 Found', '', 'Location: /elsewhere\r\n');
    await expect(translateText(config, '你好')).rejects.toThrow(/^Translation API returned HTTP 302$/);
    expect(upgrades).toHaveLength(1);
  });
  it.each([
    [{ type: 'response.incomplete', response: { incomplete_details: { reason: 'max_output_tokens' } } }, 'Translation was truncated'],
    [{ type: 'response.incomplete', response: { incomplete_details: { reason: 'content_filter' } } }, 'Translation API returned an incomplete response'],
    [{ type: 'response.failed', response: { error: { code: 'server_error', message: 'secret-test-key' } } }, 'Translation API reported a failure (server_error)'],
    [{ type: 'error', error: { code: 'secret-test-key', message: 'secret-test-key' } }, 'Translation API reported a failure'],
    [{ type: 'response.completed', response: {} }, 'Translation API returned empty content'],
  ])('rejects terminal event %# without exposing provider messages', async (event, message) => {
    onRequest = socket => socket.send(JSON.stringify(event));
    await expect(translateText(config, '你好')).rejects.toHaveProperty('message', message);
  });
  it('fails when the connection closes early, stalls or cannot be opened', async () => {
    onRequest = socket => { socket.send(JSON.stringify({ type: 'response.output_text.delta', delta: 'Partial' })); socket.close(); };
    await expect(translateText(config, '你好')).rejects.toThrow('closed the connection');
    onRequest = () => {};
    await expect(translateText(config, '你好', '', 50)).rejects.toThrow('timed out');
    const refused = createServer().listen(0, '127.0.0.1');
    await once(refused, 'listening');
    const port = (refused.address() as AddressInfo).port;
    refused.close();
    await once(refused, 'close');
    const error = await translateText({ ...config, baseUrl: `http://127.0.0.1:${port}/v1` }, '你好').catch(reason => reason);
    expect(error.message).toBe('Translation API connection failed (ECONNREFUSED)');
    await expect(translateText({ ...config, baseUrl: 'ftp://provider.example/v1' }, '你好')).rejects.toThrow('HTTP or HTTPS');
  });
});
