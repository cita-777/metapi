import { escapeHtml } from '../../shared/html.js';

const COPY = {
  zh: { ok: 'OAuth 授权成功，可以关闭此窗口', failed: 'OAuth 授权失败，请返回 Metapi 并查看服务端日志' },
  en: { ok: 'OAuth authorization succeeded. You can close this window.', failed: 'OAuth authorization failed. Return to Metapi and check the server logs.' },
};

/** 授权完成后浏览器停留的页面。它不在管理端里，语言跟随浏览器。 */
export function renderOauthCallbackPage(succeeded: boolean, acceptLanguage: string | undefined): string {
  const preferred = (acceptLanguage ?? '').split(',')[0]!.trim().toLowerCase();
  const language = !preferred || preferred.startsWith('zh') || preferred === '*' ? 'zh' : 'en';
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
