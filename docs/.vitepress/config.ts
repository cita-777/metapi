import { existsSync, globSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitepress';
import { withMermaid } from 'vitepress-plugin-mermaid';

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
    lang: 'zh-CN',
    title: 'Metapi',
    description: '中转站的中转站。开源、自托管的 AI 聚合网关与使用文档。',
    head: [
      ['link', { rel: 'icon', type: 'image/png', sizes: '32x32', href: '/favicon.png' }],
      ['link', { rel: 'icon', type: 'image/png', sizes: '64x64', href: '/favicon-64.png' }],
      ['link', { rel: 'shortcut icon', href: '/favicon.ico' }],
    ],
    cleanUrls: true,
    lastUpdated: true,
    ignoreDeadLinks: true,
    markdown: {
      codeCopyButtonTitle: '复制代码',
      container: {
        infoLabel: '说明', noteLabel: '说明', tipLabel: '提示',
        warningLabel: '注意', dangerLabel: '危险', cautionLabel: '小心',
        importantLabel: '重要', detailsLabel: '详细说明',
      },
      config(md) {
        // VitePress 1.6 的 GFM alerts 未转发 container 翻译选项。
        md.core.ruler.after('github-alerts', 'metapi-alert-labels', (state) => {
          for (const token of state.tokens) {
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
      siteTitle: 'Metapi',
      logo: '/logos/pi.svg',
      nav: [
        { text: '产品', link: '/#features' },
        { text: '认识 π', link: '/#companion' },
        { text: '使用文档', link: '/getting-started', activeMatch: '^/(?!$).*' },
        { text: '下载', link: 'https://github.com/cita-777/metapi/releases' },
      ],
      sidebar: [
        {
          text: '开始',
          items: [
            { text: '官网首页', link: '/' },
            { text: '快速上手', link: '/getting-started' },
            { text: '部署指南', link: '/deployment' },
          ],
        },
        {
          text: '使用与运维',
          items: [
            { text: '上游接入', link: '/upstream-integration' },
            { text: 'OAuth 管理', link: '/oauth' },
            { text: '配置说明', link: '/configuration' },
            { text: '更新中心', link: '/deployment#应用内一键升级' },
            { text: '客户端接入', link: '/client-integration' },
            { text: '管理 API', link: '/management-api' },
            { text: '运维手册', link: '/operations' },
            { text: '常见问题', link: '/faq' },
          ],
        },
        {
          text: '文档维护',
          items: [
            { text: '文档维护与贡献', link: '/README' },
            { text: '目录规范', link: '/project-structure' },
            { text: '问答与教程贡献规范', link: '/community/faq-tutorial-guidelines' },
          ],
        },
      ],
      socialLinks: [
        { icon: 'github', link: 'https://github.com/cita-777/metapi', ariaLabel: '查看源代码' },
      ],
      outline: {
        label: '本页目录',
        level: [2, 3],
      },
      footer: {
        message: '采用 MIT 许可 · 开源与自托管',
        copyright: '© 2026 Metapi 贡献者',
      },
      darkModeSwitchLabel: '外观',
      lightModeSwitchTitle: '切换浅色外观',
      darkModeSwitchTitle: '切换深色外观',
      sidebarMenuLabel: '文档目录',
      returnToTopLabel: '返回顶部',
      langMenuLabel: '切换语言',
      skipToContentLabel: '跳至正文',
      docFooter: { prev: '上一篇', next: '下一篇' },
      lastUpdated: { text: '最后更新', formatOptions: { dateStyle: 'medium', timeStyle: 'short' } },
      notFound: {
        title: '没有找到这个页面',
        quote: '链接可能已经变动。回到首页，继续找到你需要的内容。',
        linkLabel: '返回首页', linkText: '返回首页',
      },
      search: {
        provider: 'local',
        options: {
          translations: {
            button: { buttonText: '搜索文档', buttonAriaLabel: '搜索文档' },
            modal: {
              displayDetails: '显示详细内容', resetButtonTitle: '清空搜索',
              backButtonTitle: '关闭搜索', noResultsText: '没有找到相关结果',
              footer: {
                selectText: '选择', selectKeyAriaLabel: '回车键',
                navigateText: '切换', navigateUpKeyAriaLabel: '向上键', navigateDownKeyAriaLabel: '向下键',
                closeText: '关闭', closeKeyAriaLabel: '退出键',
              },
            },
          },
        },
      },
    },
  }),
);
