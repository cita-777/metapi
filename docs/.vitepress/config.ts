import { existsSync, globSync } from 'node:fs';
import { mkdir, writeFile } from 'node:fs/promises';
import { dirname, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitepress';
import { withMermaid } from 'vitepress-plugin-mermaid';
import { sourceDocuments, englishDocuments, localizedDocument } from './docsCatalog';
import { localeTheme, chineseSearch } from './locales';
import english from './theme/locales/en.json';
import chinese from './theme/locales/zh-CN.json';

const repoRoot = fileURLToPath(new URL('../..', import.meta.url));
const alertLabels: Record<string, string> = {
  info: '说明', note: '说明', tip: '提示', warning: '注意',
  danger: '危险', caution: '小心', important: '重要',
};

function resolveDependencyEntry(hoistedRelativePath: string, pnpmPattern: string) {
  let currentRoot = repoRoot;

  while (true) {
    const hoistedEntry = resolve(currentRoot, hoistedRelativePath);
    if (existsSync(hoistedEntry)) return hoistedEntry;

    const [pnpmEntry] = globSync(resolve(currentRoot, pnpmPattern));
    if (pnpmEntry) return pnpmEntry;

    const parentRoot = dirname(currentRoot);
    if (parentRoot === currentRoot) break;
    currentRoot = parentRoot;
  }

  return undefined;
}

const dayjsEsmEntry = resolveDependencyEntry(
  'node_modules/dayjs/esm/index.js',
  'node_modules/.pnpm/dayjs@*/node_modules/dayjs/esm/index.js',
);
const sanitizeUrlSourceEntry = resolveDependencyEntry(
  'node_modules/@braintree/sanitize-url/src/index.ts',
  'node_modules/.pnpm/@braintree+sanitize-url@*/node_modules/@braintree/sanitize-url/src/index.ts',
);

if (!dayjsEsmEntry) {
  throw new Error('Unable to resolve the dayjs ESM entry required by vitepress-plugin-mermaid.');
}

if (!sanitizeUrlSourceEntry) {
  throw new Error('Unable to resolve the sanitize-url source entry required by vitepress-plugin-mermaid.');
}

export default withMermaid(
  defineConfig({
    lang: 'en',
    title: 'Metapi',
    description: 'One gateway for your gateways. Open-source, self-hosted AI aggregation.',
    locales: {
      root: { label: 'English', lang: 'en', themeConfig: localeTheme('en') },
      zh: { label: '简体中文', lang: 'zh-CN', description: '中转站的中转站。开源、自托管的 AI 聚合网关与使用文档。', themeConfig: localeTheme('zh') },
    },
    srcExclude: [...sourceDocuments(), 'plans/**', 'plan/**'],
    rewrites: { 'en/:path*': ':path*' },
    async buildEnd(site) {
      const translated = new Set(englishDocuments());
      for (const source of sourceDocuments()) {
        if (translated.has(source)) continue;
        const target = site.site.base + 'zh/' + source.slice(0, -3);
        const output = resolve(site.outDir, source.slice(0, -3) + '.html');
        await mkdir(dirname(output), { recursive: true });
        await writeFile(output, `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="robots" content="noindex"><meta http-equiv="refresh" content="0;url=${target}"><link rel="canonical" href="${target}"><title>Metapi documentation</title></head><body><a href="${target}">Continue to documentation</a><script>location.replace(${JSON.stringify(target)}+location.search+location.hash)</script></body></html>`);
      }
    },
    head: [
      ['link', { rel: 'icon', type: 'image/png', sizes: '32x32', href: '/favicon.png' }],
      ['link', { rel: 'icon', type: 'image/png', sizes: '64x64', href: '/favicon-64.png' }],
      ['link', { rel: 'shortcut icon', href: '/favicon.ico' }],
    ],
    cleanUrls: true,
    lastUpdated: true,
    ignoreDeadLinks: true,
    markdown: {
      codeCopyButtonTitle: 'Copy code',
      config(md) {
        // Resolve English links against the finished batch, not translation order.
        md.core.ruler.before('block', 'metapi-english-links', (state) => {
          const source = typeof state.env.realPath === 'string'
            ? relative(resolve(repoRoot, 'docs'), state.env.realPath).replaceAll('\\', '/')
            : state.env.relativePath;
          if (typeof source === 'string' && source.startsWith('en/')) {
            state.src = localizedDocument(state.src, source.slice(3), 'en');
          }
        });
        // VitePress 1.6 uses one renderer; resolve page language from its render context.
        const fence = md.renderer.rules.fence!;
        md.renderer.rules.fence = (...args) => {
          const html = fence(...args);
          return args[3]?.relativePath?.startsWith('zh/') ? html.replaceAll('title="Copy code"', 'title="复制代码"') : html;
        };
        md.core.ruler.after('github-alerts', 'metapi-alert-labels', (state) => {
          if (!state.env.relativePath?.startsWith('zh/')) return;
          for (const token of state.tokens) {
            if (token.type.startsWith('container_') && token.type.endsWith('_open')) {
              const type = token.info.trim();
              const label = type === 'details' ? '详细说明' : alertLabels[type];
              if (label) token.info += ' ' + label;
            }
            if (token.type !== 'github_alert_open') continue;
            const type = String(token.meta?.type || '');
            if (token.meta?.title === type.toUpperCase() && alertLabels[type]) {
              token.meta.title = alertLabels[type];
            }
          }
        });
      },
    },
    vite: {
      resolve: {
        alias: [
          { find: /^dayjs$/, replacement: dayjsEsmEntry },
          { find: /^@braintree\/sanitize-url$/, replacement: sanitizeUrlSourceEntry },
        ],
      },
    },
    themeConfig: {
      search: { provider: 'local', options: {
        locales: { zh: { translations: chineseSearch } },
        _render(source, env, md) {
          if (env.relativePath === 'index.md' || env.relativePath === 'zh/index.md') {
            const copy = env.relativePath.startsWith('zh/') ? chinese : english;
            const sections = [
              `# Metapi\n${copy.heroTitle} ${copy.heroAccent}`,
              `## ${copy.featuresTitle} {#features}\n${copy.routingDescription} ${copy.localDescription}`,
              `## ${copy.companionTitle} {#companion}\n${copy.demoNote}`,
              `## ${copy.setupTitle} {#start}\n${copy.stepDeployDescription} ${copy.stepConnectDescription}`,
              `## ${copy.downloadTitle} {#download}\n${copy.serverDescription} ${copy.desktopTitle}`,
            ];
            return md.render(sections.join('\n\n'), env);
          }
          return md.render(source, env);
        },
      } },
    },
  }),
);
