import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App';
import './index.css';
import { normalizeLegacyRoute } from './app/routing';
import { watchBack } from './components/shared/leaving';

normalizeLegacyRoute();
// 赶在路由登记之前，未保存的表单才拦得住后退。
watchBack();

// 只有 vite --mode demo 会把常量设为 true。正式构建中演示分支连同动态 import 被移除，
// 不含 MSW 与合成数据；这里不用顶层 await，避免改变正式构建的分包结果。
if (__METAPI_DEMO__) {
  // 演示构建先启动 MSW，再渲染页面，保证第一个接口请求就被拦截。
  void import('./demo/start')
    .then(({ startDemo }) => startDemo())
    .then(() => createRoot(document.getElementById('root')!).render(<StrictMode><App /></StrictMode>));
} else {
  createRoot(document.getElementById('root')!).render(
    <StrictMode>
      <App />
    </StrictMode>,
  );
}
