import type { DefaultTheme } from 'vitepress';
import { documentLink, englishDocuments } from './docsCatalog';

const labels = {
  en: {
    product: 'Product', companion: 'Meet π', docs: 'Documentation', download: 'Download',
    start: 'Get started', home: 'Home', quickStart: 'Quick start', deployment: 'Deployment',
    usage: 'Use & operate', upstreams: 'Upstream integration', oauth: 'OAuth accounts', configuration: 'Configuration',
    updates: 'Update center', clients: 'Client integration', api: 'Management API', operations: 'Operations', faq: 'FAQ',
    maintain: 'Contribute', contributing: 'Improve the docs', structure: 'Project structure', tutorials: 'FAQ & tutorial guidelines',
  },
  zh: {
    product: '产品', companion: '认识 π', docs: '使用文档', download: '下载',
    start: '开始', home: '官网首页', quickStart: '快速上手', deployment: '部署指南',
    usage: '使用与运维', upstreams: '上游接入', oauth: 'OAuth 管理', configuration: '配置说明',
    updates: '更新中心', clients: '客户端接入', api: '管理 API', operations: '运维手册', faq: '常见问题',
    maintain: '文档维护', contributing: '文档维护与贡献', structure: '目录规范', tutorials: '问答与教程贡献规范',
  },
};

export const chineseSearch = {
  button: { buttonText: '搜索文档', buttonAriaLabel: '搜索文档' },
  modal: {
    displayDetails: '显示详细内容', resetButtonTitle: '清空搜索', backButtonTitle: '关闭搜索', noResultsText: '没有找到相关结果',
    footer: { selectText: '选择', selectKeyAriaLabel: '回车键', navigateText: '切换', navigateUpKeyAriaLabel: '向上键', navigateDownKeyAriaLabel: '向下键', closeText: '关闭', closeKeyAriaLabel: '退出键' },
  },
};

export function localeTheme(locale: 'en' | 'zh'): DefaultTheme.Config & { englishPages: string[] } {
  const l = labels[locale];
  const home = locale === 'zh' ? '/zh/' : '/';
  const doc = (path: string) => documentLink(path, locale);
  return {
    siteTitle: 'Metapi', logo: '/logos/pi.svg', i18nRouting: false,
    englishPages: englishDocuments().map(path => '/' + path.slice(0, -3)),
    nav: [
      { text: l.product, link: home + '#features' }, { text: l.companion, link: home + '#companion' },
      { text: l.docs, link: doc('/getting-started'), activeMatch: '^/(?:zh/)?(?!$).*' },
      { text: l.download, link: 'https://github.com/cita-777/metapi/releases' },
    ],
    sidebar: [
      { text: l.start, items: [{ text: l.home, link: home }, { text: l.quickStart, link: doc('/getting-started') }, { text: l.deployment, link: doc('/deployment') }] },
      { text: l.usage, items: [
        { text: l.upstreams, link: doc('/upstream-integration') }, { text: l.oauth, link: doc('/oauth') },
        { text: l.configuration, link: doc('/configuration') }, { text: l.updates, link: doc('/deployment#应用内一键升级') },
        { text: l.clients, link: doc('/client-integration') }, { text: l.api, link: doc('/management-api') },
        { text: l.operations, link: doc('/operations') }, { text: l.faq, link: doc('/faq') },
      ] },
      { text: l.maintain, items: [{ text: l.contributing, link: doc('/README') }, { text: l.structure, link: doc('/project-structure') }, { text: l.tutorials, link: doc('/community/faq-tutorial-guidelines') }] },
    ],
    socialLinks: [{ icon: 'github', link: 'https://github.com/cita-777/metapi', ariaLabel: locale === 'zh' ? '查看源代码' : 'View source code' }],
    outline: { label: locale === 'zh' ? '本页目录' : 'On this page', level: [2, 3] },
    footer: {
      message: locale === 'zh' ? '采用 MIT 许可 · 开源与自托管' : 'MIT licensed · Open source and self-hosted',
      copyright: locale === 'zh' ? '© 2026 Metapi 贡献者' : '© 2026 Metapi contributors',
    },
    ...(locale === 'zh' ? {
      darkModeSwitchLabel: '外观', lightModeSwitchTitle: '切换浅色外观', darkModeSwitchTitle: '切换深色外观',
      sidebarMenuLabel: '文档目录', returnToTopLabel: '返回顶部', langMenuLabel: '切换语言', skipToContentLabel: '跳至正文',
      docFooter: { prev: '上一篇', next: '下一篇' },
      lastUpdated: { text: '最后更新', formatOptions: { dateStyle: 'medium', timeStyle: 'short' } },
      notFound: { title: '没有找到这个页面', quote: '链接可能已经变动。回到首页，继续找到你需要的内容。', linkLabel: '返回首页', linkText: '返回首页' },
    } : { langMenuLabel: 'Change language', lastUpdated: { text: 'Last updated' } }),
  };
}
