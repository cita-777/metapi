import { setupWorker } from 'msw/browser';
import { getAuthSession, persistAuthSession } from '../../../authSession';
import { createDemoDataset } from './dataset';
import { createDemoHandlers, DEMO_TOKEN } from './handlers';
import './demo.css';

export const DEMO_BANNER_TEXT = '演示模式：所有数据均为合成数据';

// 横幅挂在 React 根节点之外，路由切换和重新渲染都不会移除。
// translate="no" 让界面的中英文切换跳过横幅，英文界面下也保持原文，不会被替换成未翻译占位。
function mountBanner() {
  const banner = document.createElement('div');
  banner.className = 'metapi-demo-banner';
  banner.setAttribute('role', 'note');
  banner.setAttribute('lang', 'zh-CN');
  banner.setAttribute('translate', 'no');
  banner.textContent = DEMO_BANNER_TEXT;
  document.body.prepend(banner);
  return banner;
}

// 仅由演示构建的入口调用：Service Worker 就绪后才渲染页面，失败时不渲染，避免请求落到真实后端。
export async function startDemo() {
  const banner = mountBanner();
  try {
    await setupWorker(...createDemoHandlers(createDemoDataset(), window.location.origin, { live: true })).start({
      quiet: true,
      onUnhandledRequest: 'bypass',
      serviceWorker: { url: `${import.meta.env.BASE_URL}mockServiceWorker.js` },
    });
  } catch (error) {
    banner.textContent = `${DEMO_BANNER_TEXT}（模拟服务启动失败，页面未加载）`;
    throw error;
  }
  // 通过公开的会话接口写入演示令牌，登录流程本身不做任何改动。
  if (!getAuthSession().token) persistAuthSession(undefined, DEMO_TOKEN);
}
