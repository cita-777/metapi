import { existsSync, globSync } from 'node:fs';
import { dirname, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { resolveDocLink } from './localeLinks';

export const docsRoot = fileURLToPath(new URL('../', import.meta.url));
export function sourceDocuments(root = docsRoot): string[] {
  return globSync('**/*.md', { cwd: root })
    .filter(path => path !== 'index.md' && !/^(?:\.|en\/|zh\/|plans?\/)/.test(path))
    .sort();
}
export function englishDocuments(root = docsRoot): string[] {
  return sourceDocuments(root).filter(path => existsSync(resolve(root, 'en', path)));
}
export function documentLink(path: string, locale: 'en' | 'zh', english = englishDocuments()): string {
  return resolveDocLink(path, locale, english.map(file => '/' + file.slice(0, -3)));
}

/** Keep source documents in place; their Chinese routes and assets share one owner. */
export function localizedDocument(content: string, source: string, locale: 'en' | 'zh', root = docsRoot): string {
  let fence = '';
  const rewrite = (href: string, image: boolean): string => {
    if (/^(?:[a-z][a-z\d+.-]*:|\/\/|#)/i.test(href)) return href;
    const [path, ...suffix] = href.split(/(?=[?#])/);
    const absolute = path.startsWith('/') ? resolve(root, '.' + path) : resolve(root, dirname(source), path);
    const target = relative(root, absolute).replaceAll('\\', '/');
    if (image) return '/' + target + suffix.join('');
    if (path === '/') return locale === 'en' ? '/' : '/zh/';
    const markdown = path.endsWith('.md') || existsSync(absolute + '.md');
    if (!target.startsWith('../') && markdown) {
      const route = '/' + target.replace(/\.md$/, '') + suffix.join('');
      // The current English page will exist once this translation is saved.
      const english = [...englishDocuments(root), ...(locale === 'en' ? [source] : [])];
      return documentLink(route, locale, english);
    }
    return href;
  };
  return content.split('\n').map(line => {
    const marker = line.match(/^\s*(`{3,}|~{3,})/);
    if (marker) {
      if (!fence) fence = marker[1];
      else if (marker[1][0] === fence[0] && marker[1].length >= fence.length) fence = '';
      return line;
    }
    if (fence) return line;
    return line.replace(/(!?\[[^\]\n]*\]\()([^\s)]+)(\))/g, (_, prefix: string, href: string, close: string) =>
      prefix + rewrite(href, prefix.startsWith('!')) + close)
      .replace(/(<img\b[^>]*\bsrc=["'])([^"']+)(["'])/g, (_, prefix: string, href: string, close: string) => prefix + rewrite(href, true) + close);
  }).join('\n');
}
