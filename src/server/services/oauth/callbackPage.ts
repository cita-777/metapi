import { escapeHtml } from '../../shared/html.js';

const COPY = {
  zh: { ok: 'OAuth 授权成功，可以关闭此窗口', failed: 'OAuth 授权失败，请返回 Metapi 的「OAuth 管理」查看结果并核对已有连接' },
  en: { ok: 'OAuth authorization succeeded. You can close this window.', failed: 'OAuth authorization failed. Return to OAuth accounts in Metapi to check the result and review existing connections.' },
};

/** 按权重选语言，权重相同时排在前面的优先。没有给出语言时用中文，给出的都不支持时用英文。 */
function preferredLanguage(acceptLanguage = ''): keyof typeof COPY {
  const ranges = acceptLanguage.toLowerCase().split(',')
    .map((range) => {
      const [tag = '', ...params] = range.split(';').map((part) => part.trim());
      const weight = params.find((param) => param.startsWith('q='));
      return { tag, weight: weight === undefined ? 1 : Number(weight.slice(2)) || 0 };
    })
    .filter(({ tag }) => tag);
  const accepted = ranges.filter(({ weight }) => weight > 0).sort((left, right) => right.weight - left.weight);
  const supported = accepted.map(({ tag }) => tag.split('-')[0]).find((tag) => tag === 'zh' || tag === 'en');
  if (supported === 'zh' || supported === 'en') return supported;
  return ranges.length === 0 || accepted[0]?.tag === '*' ? 'zh' : 'en';
}

/** 授权完成后浏览器停留的页面。它不在管理端里，语言跟随浏览器。 */
export function renderOauthCallbackPage(succeeded: boolean, acceptLanguage: string | undefined): string {
  const language = preferredLanguage(acceptLanguage);
  return `<!doctype html>
<html lang="${language === 'zh' ? 'zh-CN' : 'en'}">
  <head>
    <meta charset="utf-8" />
    <title>OAuth Callback</title>
  </head>
  <body>
    <script>window.close();</script>
    ${escapeHtml(succeeded ? COPY[language].ok : COPY[language].failed)}
  </body>
</html>`;
}
