export function resolveDocLink(path: string, locale: 'en' | 'zh', englishPages: readonly string[]): string {
  const [rawRoute, hash] = path.split('#');
  const route = rawRoute.replace(/\.md$/, '');
  if (route === '/' || route === '/index') return locale === 'en' ? '/' : '/zh/';
  const translated = locale === 'en' && englishPages.includes(route);
  return `${translated ? '' : '/zh'}${route}${hash ? `#${hash}` : ''}`;
}

export function hasLocaleCounterpart(relativePath: string, englishPages: readonly string[]): boolean {
  if (!relativePath.startsWith('zh/') || relativePath === 'zh/index.md') return true;
  return englishPages.includes('/' + relativePath.slice(3).replace(/\.md$/, ''));
}
