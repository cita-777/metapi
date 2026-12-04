import { beforeAll, describe, expect, it, vi } from 'vitest';
import { createMarkdownRenderer, type MarkdownRenderer } from 'vitepress';
import { translateText, validateMarkdown, validateMessages } from './translation.js';

let md: MarkdownRenderer;
beforeAll(async () => { md = await createMarkdownRenderer(process.cwd()); });
describe('Translation output contracts', () => {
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
