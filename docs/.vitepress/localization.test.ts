import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import english from './theme/locales/en.json';
import chinese from './theme/locales/zh-CN.json';
import { hasLocaleCounterpart, resolveDocLink } from './localeLinks';
import { sourceDocuments, localizedDocument } from './docsCatalog';
import config from './config';

let directory: string | undefined;
afterEach(() => { if (directory) rmSync(directory, { recursive: true, force: true }); directory = undefined; });
describe('Website localization', () => {
  it('defaults to English and offers a complete Chinese locale', () => {
    expect(config.lang).toBe('en');
    expect(config.locales?.root.lang).toBe('en');
    expect(config.locales?.zh.lang).toBe('zh-CN');
    expect(Object.keys(english).sort()).toEqual(Object.keys(chinese).sort());
    for (const value of Object.values(english)) {
      expect(value.trim()).not.toBe('');
      expect(value).not.toMatch(/\p{Script=Han}/u);
    }
  });
  it('links only to existing translations and keeps Chinese anchors readable', () => {
    expect(resolveDocLink('/getting-started', 'en', ['/getting-started'])).toBe('/getting-started');
    expect(resolveDocLink('/getting-started', 'en', [])).toBe('/zh/getting-started');
    expect(resolveDocLink('/getting-started', 'zh', ['/getting-started'])).toBe('/zh/getting-started');
    expect(resolveDocLink('/deployment#应用内一键升级', 'en', ['/deployment'])).toBe('/deployment#应用内一键升级');
    expect(resolveDocLink('/deployment#应用内一键升级', 'en', [])).toBe('/zh/deployment#应用内一键升级');
  });
  it('uses the English homepage when the language menu has no translated counterpart', () => {
    expect(hasLocaleCounterpart('zh/faq.md', [])).toBe(false);
    expect(hasLocaleCounterpart('zh/community/guide.md', ['/faq'])).toBe(false);
    expect(hasLocaleCounterpart('zh/faq.md', ['/faq'])).toBe(true);
    expect(hasLocaleCounterpart('zh/community/guide.md', ['/community/guide'])).toBe(true);
    expect(hasLocaleCounterpart('zh/index.md', [])).toBe(true);
    expect(hasLocaleCounterpart('faq.md', ['/faq'])).toBe(true);
  });
  it('publishes original docs under Chinese routes without collecting local plans or translations', () => {
    directory = mkdtempSync(join(tmpdir(), 'metapi-docs-locale-'));
    for (const path of ['en', 'zh', 'plans', '.vitepress', 'community']) mkdirSync(join(directory, path));
    for (const path of ['index.md', 'faq.md', 'en/faq.md', 'zh/index.md', 'plans/private.md', '.vitepress/notes.md', 'community/guide.md']) writeFileSync(join(directory, path), '# Example');
    expect(sourceDocuments(directory)).toEqual(['community/guide.md', 'faq.md']);
    const source = '[FAQ](../faq.md#问题)\n![Preview](../screenshots/dashboard.png)\n```md\n[Keep](../faq.md)\n```';
    expect(localizedDocument(source, 'community/guide.md', 'zh', directory)).toBe('[FAQ](/zh/faq#问题)\n![Preview](/screenshots/dashboard.png)\n```md\n[Keep](../faq.md)\n```');
    expect(localizedDocument('[FAQ](../faq.md#问题)', 'community/guide.md', 'en', directory)).toBe('[FAQ](/faq#问题)');
    rmSync(join(directory, 'en/faq.md'));
    expect(localizedDocument('[FAQ](../faq.md#问题)', 'community/guide.md', 'en', directory)).toBe('[FAQ](/zh/faq#问题)');
    writeFileSync(join(directory, 'en/faq.md'), '# FAQ {#问题}');
    expect(localizedDocument('[FAQ](../faq.md#问题)', 'community/guide.md', 'en', directory)).toBe('[FAQ](/faq#问题)');
  });
});
