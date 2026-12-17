import { MotionGlobalConfig } from 'motion/react';
import { afterEach, vi } from 'vitest';
import { checkLayout } from './invariants';
import { readLayout } from './layout';
import type { Measurement } from './ratchet';
import { viewports } from './viewports';

// 仅作用于测试 iframe。系统减少动态效果不会自动跳过 Motion 的延迟和位移。
MotionGlobalConfig.skipAnimations = true;

async function readyRoot(storyId: string) {
  const main = document.querySelector('main');
  if (!main?.firstElementChild) throw new Error('未挂载 story ' + storyId);

  // 日志与路由依赖异步 fixture，路由的编辑器还需等待 lazy 模块和 Portal。
  if (storyId.endsWith('--loading')) return main;
  return vi.waitFor(() => {
    if (storyId.startsWith('v2g-路由详情--') && !storyId.endsWith('--error')) {
      const sheet = document.querySelector('[data-workbench-modal]');
      if (!sheet) throw new Error('路由详情未打开');
      return sheet;
    }
    if (main.querySelector('[role=status]')?.textContent?.startsWith('正在读取')) throw new Error('仍在加载');
    return main;
  }, { timeout: 12000 });
}

function nextFrame() {
  return new Promise(resolve => requestAnimationFrame(resolve));
}

// addon-vitest 将 story id 放在测试元数据中，测量必须在下一次挂载清理 DOM 前完成。
afterEach(async ({ task }) => {
  const { storyId } = task.meta as { storyId?: string };
  if (!storyId) throw new Error('缺少 story id');
  const root = await readyRoot(storyId);
  await document.fonts.ready;
  // 给 ResizeObserver 和嵌套帧一次更新机会，结束有限 CSS 动画，保留无限加载指示器。
  for (let i = 0; i < 3; i++) {
    await nextFrame();
    for (const animation of document.getAnimations()) {
      if (Number.isFinite(animation.effect?.getComputedTiming().endTime)) animation.finish();
    }
  }
  const { theme, palette } = document.documentElement.dataset;
  if (!theme || !palette || !root.isConnected) throw new Error('预览未就绪 ' + storyId);

  const mobile = Object.values(viewports).some(v => v.type === 'mobile' && parseFloat(v.styles.width) === innerWidth);
  const layout = readLayout(root, mobile);
  if (!layout.boxes.length && !layout.texts.length) throw new Error('无可测量元素 ' + storyId);
  const measurement: Measurement = {
    storyId, viewport: innerWidth + 'x' + innerHeight, theme, palette,
    checks: mobile ? 3 : 2, textCount: layout.texts.length, boxCount: layout.boxes.length,
    findings: checkLayout(layout),
  };
  Object.assign(task.meta, { measurement });
});
