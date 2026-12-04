export function resolveDocLink(path: string, locale: 'en' | 'zh', englishPages: readonly string[]): string {
  const [rawRoute, hash] = path.split('#');
  const route = rawRoute.replace(/\.md$/, '');
  if (route === '/' || route === '/index') return locale === 'en' ? '/' : '/zh/';
  const translated = locale === 'en' && englishPages.includes(route) && (!hash || !/\p{Script=Han}/u.test(hash));
  return `${translated ? '' : '/zh'}${route}${hash ? `#${hash}` : ''}`;
}
